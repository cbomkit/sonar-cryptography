using System.Security.Cryptography;

public class CSharpArgumentSelection
{
    public void Selected()
    {
        // The selector picks Wrap's curve argument, so its factory call supplies the curve.
        var wrapped = ECDsa.Create(Curves.Wrap("signing", ECCurve.CreateFromFriendlyName("secp256k1")));

        // A keyword argument binds the same parameter.
        var keyword = ECDsa.Create(curve: Curves.Wrap("signing", ECCurve.CreateFromFriendlyName("secp384r1")));
    }

    public void Unselected()
    {
        // A curve outside Wrap is not selected, even though the unselected rule would find it.
        var direct = ECDsa.Create(ECCurve.CreateFromFriendlyName("secp521r1"));

        // Another wrapper, or Wrap with a different arity, selects nothing.
        var other = ECDsa.Create(Curves.Other(ECCurve.CreateFromFriendlyName("secp256k1")));
        var unary = ECDsa.Create(Curves.Wrap(ECCurve.CreateFromFriendlyName("secp256k1")));
    }
}

public static class Curves
{
    public static ECCurve Wrap(string name, ECCurve curve) => curve;

    public static ECCurve Wrap(ECCurve curve) => curve;

    public static ECCurve Other(ECCurve curve) => curve;
}
