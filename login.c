#include "login.h"
#include "telnet-protocol.h"
#include "settings.h"
#include <sys/types.h>
#include <grp.h>
#include "Authenticate.h"

static void LoginHandleSUGroup(const char *User, const char *SUGroup)
{
    struct group *gr;
    char **p_user;
    int AllowSU=FALSE;

    gr=getgrent();
    while (gr)
    {
        if (strcmp(gr->gr_name, SUGroup)==0)
        {
            p_user=gr->gr_mem;
            while (*p_user)
            {
                if (strcmp(*p_user, SUGroup)==0) AllowSU=TRUE;
                p_user=gr->gr_mem;
            }
        }
        gr=getgrent();
    }

    if (! AllowSU) SetNoSU();
}



static void LoginPostProcessSession(TSession *Session)
{
    const char *ptr;
    char *Token=NULL;
    int len;

//Now that we've used the password, blank it from memory!
    len=StrLen(Session->Password);
    if (len > 0) memset(Session->Password,0,len);

    if (StrValid(Settings.SUGroup)) LoginHandleSUGroup(Session->RealUser, Settings.SUGroup);
    if (Settings.Flags & FLAG_NOSU) SetNoSU();


    ptr=GetToken(Session->ProcessConfig, "\\S", &Token, 0);
    while (ptr)
    {
        if (strcmp(Token, "nosu")==0) SetNoSU();
        ptr=GetToken(ptr, "\\S", &Token, 0);
    }

    Destroy(Token);
}


static int LoginAskUserName(TSession *Session)
{
    char *Tempstr=NULL;
    time_t Duration, Start, Now, LastActivity;
    int result;

        time(&LastActivity);
        if (Settings.Flags & FLAG_CHALLENGE)
        {
            Session->Challenge=GenerateSalt(Session->Challenge, 24);
            Tempstr=MCopyStr(Tempstr, "Challenge/Response String: ", Session->Challenge, "\r\n", NULL);
            STREAMWriteLine(Tempstr, Session->S);
        }


        //Clear out any crap
        STREAMSetTimeout(Session->S, 5);
        result=1;
				while (result > 0)
				{
        result=TelnetReadBytes(Session->S, &Tempstr, 4096, TNRB_ECHO | TNRB_NOPTY | TNRB_NONBLOCK);
				}
        if (Settings.IdleTimeout > 0) STREAMSetTimeout(Session->S, Settings.IdleTimeout);

        STREAMWriteLine("login: ", Session->S);
        STREAMFlush(Session->S);

        result=TelnetReadBytes(Session->S, &Tempstr, 4096, TNRB_ECHO | TNRB_NOPTY);
        if (result > 0)
        {
            Session->User=CopyStrLen(Session->User, Tempstr, result);
            StripTrailingWhitespace(Session->User);
        }


Destroy(Tempstr);

if (StrValid(Session->User)) return(TRUE);
return(FALSE);
}


static int LoginAskPassword(TSession *Session)
{
int result;
char *Tempstr=NULL;

    STREAMWriteLine("Password: ", Session->S);
    STREAMFlush(Session->S);
    result=TelnetReadBytes(Session->S, &Tempstr, 4096, TNRB_NOPTY);
    if (result > 0)
    {
        Session->Password=CopyStrLen(Session->Password, Tempstr, result);
        StripTrailingWhitespace(Session->Password);
    }

Destroy(Tempstr);

if (StrValid(Session->Password)) return(TRUE);
return(FALSE);
}


static int LoginAuthenticate(TSession *Session)
{
int RetVal=FALSE;

    if ((Settings.Flags & FLAG_LOCALONLY) && (! StrValid(Session->ClientMAC)))
    {
        syslog(Settings.ErrorLogLevel,"%s@%s NOT LOCAL. Denying Login.",Session->User,Session->ClientIP);
    }
    else if (Settings.Flags & FLAG_HONEYPOT) syslog(Settings.ErrorLogLevel,"%s@%s login denied (honeypot mode)",Session->User,Session->ClientIP);
    else if (
        (! (Session->Flags & FLAG_DENYAUTH)) &&
        (Authenticate(Session))
    )  RetVal=TRUE;

return(RetVal);
}


//this function ONLY Authenticates the user,
//Anything to do with setting up the user's environment should be in
//RunTelnetSession
int Login(TSession *Session)
{
    char *Tempstr=NULL;
    int result, RetVal=FALSE;
    time_t Duration, Start, Now, LastActivity;


    Session->User=CopyStr(Session->User,NULL);
    Session->Password=CopyStr(Session->Password,NULL);
    if (Settings.IdleTimeout > 0) STREAMSetTimeout(Session->S, Settings.IdleTimeout);

		if (LoginAskUserName(Session))
    {
			LoginAskPassword(Session);
    }

    STREAMWriteLine("\r\n",Session->S);

    if (Settings.Flags & FLAG_LOGCREDS) syslog(Settings.ErrorLogLevel,"%s@%s creds: user=%s pass=%s",Session->User,Session->ClientIP,Session->User,Session->Password);


    RetVal=LoginAuthenticate(Session);

    LoginPostProcessSession(Session);

    //STREAMDisassociateFromFD(S);
    Destroy(Tempstr);

    return(RetVal);
}


