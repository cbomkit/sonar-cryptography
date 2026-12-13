using System.Security.Cryptography;
using MailKit.Net.Imap;
using MailKit.Security;

public class LibrarySelection
{
    /* .NET's own API: a platform rule, run under any selection. */
    public void Platform()
    {
        var aes = Aes.Create();
    }

    /* MailKit's: run only when mailkit is listed. */
    public void Library(ImapClient client)
    {
        client.Connect("imap.example.org", 993, SecureSocketOptions.SslOnConnect);
    }

    /* .NET 8's SHA-3: skipped when an earlier dotnet release is listed. */
    public void Since8()
    {
        var sha3 = SHA3_256.Create();
    }
}
