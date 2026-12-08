using System.Collections.Generic;
using System.Numerics;
using System;

namespace EllipticCurve
{
    public class GLVParams
    {
        // GLV endomorphism parameters. The endomorphism is phi((x, y)) =
        // (beta*x, y), equivalent to lambda*P on the curve. The basis vectors
        // {(a1, b1), (a2, b2)} from Gauss reduction let us split a 256-bit
        // scalar k into two ~128-bit scalars (k1, k2) with k = k1 + k2*lambda
        // (mod N).
        public BigInteger beta { get; private set; }
        public BigInteger lambda { get; private set; }
        public BigInteger a1 { get; private set; }
        public BigInteger b1 { get; private set; }
        public BigInteger a2 { get; private set; }
        public BigInteger b2 { get; private set; }

        public GLVParams(BigInteger beta, BigInteger lambda, BigInteger a1, BigInteger b1, BigInteger a2, BigInteger b2) {
            this.beta = beta;
            this.lambda = lambda;
            this.a1 = a1;
            this.b1 = b1;
            this.a2 = a2;
            this.b2 = b2;
        }
    }

    public class CurveFp
    {
        public BigInteger A { get; private set; }
        public BigInteger B { get; private set; }
        public BigInteger P { get; private set; }
        public BigInteger N { get; private set; }
        public int NBitLength { get; private set; }
        public Point G { get; private set; }
        public string name { get; private set; }
        public int[] oid { get; private set; }
        public string nistName { get; private set; }
        // GLV endomorphism parameters (only for curves that support one,
        // e.g. secp256k1). null means no endomorphism; fall back to Shamir+JSF.
        public GLVParams glvParams { get; private set; }

        // Precomputed table of powers-of-two multiples of G in affine form
        // ([G, 2G, 4G, ..., 2^NBitLength·G]) for fast fixed-base scalar
        // multiplication (n*G) using width-2 NAF. Lazily initialized;
        // guarded by lock for thread-safe construction.
        internal Point[] generatorPowersTable;
        internal readonly object generatorPowersTableLock = new object();


        public CurveFp(BigInteger A, BigInteger B, BigInteger P, BigInteger N, BigInteger Gx, BigInteger Gy, string name, int[] oid, string nistName = "", GLVParams glvParams = null) {
            this.A = A;
            this.B = B;
            this.P = P;
            this.N = N;
            this.NBitLength = Utils.Integer.bitLength(N);
            G = new Point(Gx, Gy);
            this.name = name;
            this.nistName = nistName;
            this.oid = oid;
            this.glvParams = glvParams;
        }

        public bool contains(Point p) {
            if (p.x < 0 || p.x > this.P - 1) {
                return false;
            }
            if (p.y < 0 || p.y > this.P - 1) {
                return false;
            }
            if (!Utils.Integer.modulo(
                BigInteger.Pow(p.y, 2) - (BigInteger.Pow(p.x, 3) + A * p.x + B),
                P
            ).IsZero) {
                return false;
            }
            return true;
        }

        public int length() {
            string hex = N.ToString("X");
            // Remove leading zero that BigInteger adds for positive numbers with high bit set
            if (hex.Length > 1 && hex[0] == '0') {
                hex = hex.Substring(1);
            }
            return (1 + hex.Length) / 2;
        }

        public BigInteger y(BigInteger x, bool isEven) {
            BigInteger ySquared = Utils.Integer.modulo(
                BigInteger.ModPow(x, 3, P) + A * x + B,
                P
            );
            BigInteger yVal = EcdsaMath.modularSquareRoot(ySquared, P);
            if (isEven != (yVal % 2 == 0)) {
                yVal = P - yVal;
            }
            return yVal;
        }

    }

    public static class Curves {

        private static Dictionary<string, CurveFp> _curvesByOid = new Dictionary<string, CurveFp>();

        public static void add(CurveFp curve) {
            string key = string.Join(",", curve.oid);
            _curvesByOid[key] = curve;
        }

        public static CurveFp getByOid(int[] oid) {
            string stringOid = string.Join(",", oid);
            if (!_curvesByOid.ContainsKey(stringOid)) {
                List<string> names = new List<string>();
                foreach (var kvp in _curvesByOid) {
                    names.Add(kvp.Value.name);
                }
                throw new ArgumentException(
                    "Unknown curve with oid [" +
                    string.Join(", ", oid) +
                    "]; The following are registered: " +
                    string.Join(", ", names)
                );
            }
            return _curvesByOid[stringOid];
        }

        public static CurveFp getCurveByName(string name) {
            name = name.ToLower();

            if (name == "secp256k1") {
                return secp256k1;
            }
            if (name == "p256" || name == "prime256v1") {
                return prime256v1;
            }
            if (name == "p384" || name == "secp384r1") {
                return secp384r1;
            }

            throw new ArgumentException("unknown curve " + name);
        }

        public static CurveFp secp256k1 = new CurveFp(
            Utils.BinaryAscii.numberFromHex("0000000000000000000000000000000000000000000000000000000000000000"),
            Utils.BinaryAscii.numberFromHex("0000000000000000000000000000000000000000000000000000000000000007"),
            Utils.BinaryAscii.numberFromHex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"),
            Utils.BinaryAscii.numberFromHex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"),
            Utils.BinaryAscii.numberFromHex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
            Utils.BinaryAscii.numberFromHex("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"),
            "secp256k1",
            new int[] { 1, 3, 132, 0, 10 },
            nistName: "",
            // GLV endomorphism phi((x,y)) = (beta*x, y), equivalent to lambda*P.
            // Basis vectors from Gauss reduction; used to split a 256-bit
            // scalar k into two ~128-bit scalars (k1, k2) with k = k1 + k2*lambda
            // (mod N).
            glvParams: new GLVParams(
                beta: Utils.BinaryAscii.numberFromHex("7ae96a2b657c07106e64479eac3434e99cf0497512f58995c1396c28719501ee"),
                lambda: Utils.BinaryAscii.numberFromHex("5363ad4cc05c30e0a5261c028812645a122e22ea20816678df02967c1b23bd72"),
                a1: Utils.BinaryAscii.numberFromHex("3086d221a7d46bcde86c90e49284eb15"),
                b1: -Utils.BinaryAscii.numberFromHex("e4437ed6010e88286f547fa90abfe4c3"),
                a2: Utils.BinaryAscii.numberFromHex("114ca50f7a8e2f3f657c1108d9d44cfd8"),
                b2: Utils.BinaryAscii.numberFromHex("3086d221a7d46bcde86c90e49284eb15")
            )
        );

        public static CurveFp prime256v1 = new CurveFp(
            Utils.BinaryAscii.numberFromHex("ffffffff00000001000000000000000000000000fffffffffffffffffffffffc"),
            Utils.BinaryAscii.numberFromHex("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
            Utils.BinaryAscii.numberFromHex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),
            Utils.BinaryAscii.numberFromHex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
            Utils.BinaryAscii.numberFromHex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
            Utils.BinaryAscii.numberFromHex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
            "prime256v1",
            new int[] { 1, 2, 840, 10045, 3, 1, 7 },
            "P-256"
        );

        public static CurveFp p256 = prime256v1;

        public static CurveFp secp384r1 = new CurveFp(
            Utils.BinaryAscii.numberFromHex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc"),
            Utils.BinaryAscii.numberFromHex("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef"),
            Utils.BinaryAscii.numberFromHex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"),
            Utils.BinaryAscii.numberFromHex("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"),
            Utils.BinaryAscii.numberFromHex("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"),
            Utils.BinaryAscii.numberFromHex("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"),
            "secp384r1",
            new int[] { 1, 3, 132, 0, 34 },
            "P-384"
        );

        public static CurveFp p384 = secp384r1;

        public static CurveFp[] supportedCurves = { secp256k1, prime256v1, secp384r1 };

        public static Dictionary<string, CurveFp> curvesByOid = new Dictionary<string, CurveFp>() {
            {string.Join(",", secp256k1.oid), secp256k1},
            {string.Join(",", prime256v1.oid), prime256v1}
        };

        static Curves() {
            add(secp256k1);
            add(prime256v1);
            add(secp384r1);
        }
    }

}
