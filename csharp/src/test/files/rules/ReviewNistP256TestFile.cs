using System.Security.Cryptography;

class ReviewNistP256TestFile
{
    void Curves()
    {
        using var namedCurve = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var friendlyName = ECDsa.Create(ECCurve.CreateFromFriendlyName("prime256v1"));
        using var oid = ECDiffieHellman.Create(ECCurve.CreateFromValue("1.2.840.10045.3.1.7"));
        using var windowsAlias = ECDsa.Create(ECCurve.CreateFromFriendlyName("x962P256v1"));
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var k256 = ECDsa.Create(ECCurve.CreateFromFriendlyName("secp256k1"));
        using var sizeOnly = new ECDsaCng(256);
        using var unspecified = ECDsa.Create();
    }
}
