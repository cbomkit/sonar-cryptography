using System.Security.Cryptography;

public class DotNetAESFeedbackSizeTestFile
{
    public void Cfb8()
    {
        var aes = Aes.Create(); // Noncompliant
        aes.KeySize = 128;
        aes.Mode = CipherMode.CFB;
        aes.FeedbackSize = 8;
        var encryptor = aes.CreateEncryptor();
    }

    public void Cfb128()
    {
        var aes = Aes.Create(); // Noncompliant
        aes.KeySize = 128;
        aes.Mode = CipherMode.CFB;
        aes.FeedbackSize = 128;
        var encryptor = aes.CreateEncryptor();
    }

    public void CfbWithTheDefaultFeedback()
    {
        var aes = Aes.Create(); // Noncompliant
        aes.KeySize = 128;
        aes.Mode = CipherMode.CFB;
        var encryptor = aes.CreateEncryptor();
    }

    public void Cfb128OneShot()
    {
        var aes = Aes.Create(); // Noncompliant
        aes.KeySize = 128;
        byte[] ciphertext = aes.EncryptCfb(new byte[16], new byte[16], PaddingMode.None, 128);
    }

    public void TripleDesCfb8()
    {
        var tdes = TripleDES.Create(); // Noncompliant
        tdes.Mode = CipherMode.CFB;
        tdes.FeedbackSize = 8;
        var encryptor = tdes.CreateEncryptor();
    }

    public void FeedbackSizeWithoutMode()
    {
        var aes = Aes.Create(); // Noncompliant
        aes.KeySize = 128;
        aes.FeedbackSize = 8;
        var encryptor = aes.CreateEncryptor();
    }
}
