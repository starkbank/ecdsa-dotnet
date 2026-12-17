using System;
using System.Collections.Generic;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Xunit;
using EllipticCurve;

namespace StarkbankEcdsaTests {

    public class TestP384 {

        private static BigInteger hex(string value) {
            return EllipticCurve.Utils.BinaryAscii.numberFromHex(value);
        }

        private static readonly BigInteger rfcX = hex("6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5");
        private static readonly BigInteger rfcUx = hex("EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13");
        private static readonly BigInteger rfcUy = hex("8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720");
        private static readonly BigInteger sampleR = hex("94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46");
        private static readonly BigInteger sampleS = hex("99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8");
        private static readonly BigInteger testR = hex("8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB");
        private static readonly BigInteger testS = hex("DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5");

        // Absolute path from the test binary: PathFixture shifts the working
        // directory once per class that uses it, so a second user would drift.
        private static string fixturePath(string name) {
            return System.IO.Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "files", name);
        }

        private static string message() {
            return EllipticCurve.Utils.File.read(fixturePath("message.txt"));
        }

        private static PrivateKey p384PrivateKey() {
            return PrivateKey.fromPem(EllipticCurve.Utils.File.read(fixturePath("p384PrivateKey.pem")));
        }

        private static PublicKey p384PublicKey() {
            return PublicKey.fromPem(EllipticCurve.Utils.File.read(fixturePath("p384PublicKey.pem")));
        }

        private static Signature signatureFile(string name) {
            return Signature.fromDer(EllipticCurve.Utils.File.readBytes(fixturePath(name)));
        }

        private static CurveFp freshCurve(CurveFp from, int[] oid) {
            return new CurveFp(from.A, from.B, from.P, from.N, from.G.x, from.G.y, from.name, oid);
        }

        // S1
        [Fact]
        public void testOpenSslSignatureDefaultHash() {
            Assert.True(Ecdsa.verify(message(), signatureFile("p384SignatureDer.txt"), p384PublicKey()));
        }

        // S2
        [Fact]
        public void testOpenSslSha512Signature() {
            Assert.True(Ecdsa.verify(message(), signatureFile("p384Sha512SignatureDer.txt"), p384PublicKey(), "sha512"));
        }

        // S3
        [Fact]
        public void testPrivateKeyPem() {
            PrivateKey privateKey = p384PrivateKey();
            Assert.Equal("secp384r1", privateKey.curve.name);
            byte[] der = privateKey.toDer();
            Assert.Equal(167, der.Length);
            Assert.Equal(0x30, der[0]);
            Assert.Equal(0x81, der[1]);
            string keyBlock = EllipticCurve.Utils.File.read(fixturePath("p384PrivateKey.pem"))
                .Split(new string[] { "-----BEGIN EC PRIVATE KEY-----" }, StringSplitOptions.None)[1];
            Assert.Equal(EllipticCurve.Utils.Der.fromPem(keyBlock), der);
            Assert.Equal(privateKey.secret, PrivateKey.fromPem(privateKey.toPem()).secret);
        }

        [Fact]
        public void testPublicKeyDerMatchesFixture() {
            string pem = EllipticCurve.Utils.File.read(fixturePath("p384PublicKey.pem"));
            Assert.Equal(EllipticCurve.Utils.Der.fromPem(pem), p384PublicKey().toDer());
        }

        // S4
        [Fact]
        public void testDerivedPublicKey() {
            Point derived = p384PrivateKey().publicKey().point;
            Point expected = p384PublicKey().point;
            Assert.Equal(expected.x, derived.x);
            Assert.Equal(expected.y, derived.y);
        }

        // S5
        [Fact]
        public void testRoundTrip() {
            PrivateKey privateKey = p384PrivateKey();
            Signature signature = Ecdsa.sign(message(), privateKey);
            Assert.True(Ecdsa.verify(message(), signature, privateKey.publicKey()));
            Assert.False(Ecdsa.verify("M" + message().Substring(1), signature, privateKey.publicKey()));
            Assert.True(signature.s <= Curves.secp384r1.N / 2);
        }

        // S6
        [Fact]
        public void testDefaultIsSha384() {
            PrivateKey privateKey = p384PrivateKey();
            PublicKey publicKey = privateKey.publicKey();
            Signature signature = Ecdsa.sign(message(), privateKey);
            Assert.True(Ecdsa.verify(message(), signature, publicKey, "sha384"));
            Assert.False(Ecdsa.verify(message(), signature, publicKey, "sha256"));
        }

        // S7
        [Fact]
        public void testExplicitSha256() {
            PrivateKey privateKey = p384PrivateKey();
            Signature signature = Ecdsa.sign(message(), privateKey, "sha256");
            Assert.True(Ecdsa.verify(message(), signature, privateKey.publicKey(), "sha256"));
        }

        // S8
        [Fact]
        public void testRfc6979Vectors() {
            PublicKey publicKey = new PrivateKey("secp384r1", rfcX).publicKey();
            Assert.Equal(rfcUx, publicKey.point.x);
            Assert.Equal(rfcUy, publicKey.point.y);
            Assert.True(Ecdsa.verify("sample", new Signature(sampleR, sampleS), publicKey, "sha384"));
            Assert.True(Ecdsa.verify("test", new Signature(testR, testS), publicKey, "sha384"));
            Assert.False(Ecdsa.verify("sample", new Signature(sampleR, sampleS + 1), publicKey, "sha384"));
            Assert.False(Ecdsa.verify("test", new Signature(testR, testS + 1), publicKey, "sha384"));
        }

        // S9
        [Fact]
        public void testCompressedKey() {
            PublicKey publicKey = p384PublicKey();
            PublicKey restored = PublicKey.fromCompressed(publicKey.toCompressed(), Curves.secp384r1);
            Assert.Equal(publicKey.point.x, restored.point.x);
            Assert.Equal(publicKey.point.y, restored.point.y);
        }

        // S10
        [Fact]
        public void testCrossCurveVerifyNeverThrows() {
            PublicKey p384Key = p384PublicKey();
            PublicKey k1Key = PublicKey.fromPem(EllipticCurve.Utils.File.read(fixturePath("publicKey.pem")));
            Assert.False(Ecdsa.verify(message(), signatureFile("p384SignatureDer.txt"), k1Key));
            Assert.False(Ecdsa.verify(message(), signatureFile("signatureDer.txt"), p384Key));
            Assert.False(Ecdsa.verify(message(), signatureFile("p256SignatureDer.txt"), p384Key));
        }

        // S11
        [Fact]
        public void testOutOfRange() {
            PublicKey publicKey = p384PublicKey();
            BigInteger n = Curves.secp384r1.N;
            Assert.False(Ecdsa.verify(message(), new Signature(0, sampleS), publicKey));
            Assert.False(Ecdsa.verify(message(), new Signature(sampleR, 0), publicKey));
            Assert.False(Ecdsa.verify(message(), new Signature(n, sampleS), publicKey));
            Assert.False(Ecdsa.verify(message(), new Signature(sampleR, n), publicKey));
        }

        // S12
        [Fact]
        public void testInvalidPoints() {
            CurveFp curve = Curves.secp384r1;
            byte[] badPoint = EllipticCurve.Utils.Der.combineByteArrays(new List<byte[]> {
                EllipticCurve.Utils.BinaryAscii.stringFromNumber(curve.G.x, curve.length()),
                EllipticCurve.Utils.BinaryAscii.stringFromNumber(curve.G.y + 1, curve.length())
            });
            ArgumentException offCurve = Assert.Throws<ArgumentException>(() => PublicKey.fromString(badPoint, curve));
            Assert.Contains("is not valid for curve secp384r1", offCurve.Message);

            int[] ecPublicKeyOid = { 1, 2, 840, 10045, 2, 1 };
            byte[] mislabeled = EllipticCurve.Utils.Der.encodeSequence(new List<byte[]> {
                EllipticCurve.Utils.Der.encodeSequence(new List<byte[]> {
                    EllipticCurve.Utils.Der.encodeOid(ecPublicKeyOid),
                    EllipticCurve.Utils.Der.encodeOid(Curves.secp256k1.oid)
                }),
                EllipticCurve.Utils.Der.encodeBitString(p384PublicKey().toString(true))
            });
            ArgumentException wrongLength = Assert.Throws<ArgumentException>(() => PublicKey.fromDer(mislabeled));
            Assert.Contains("string length [96] should be 64", wrongLength.Message);
        }

        // S13
        [Theory]
        [InlineData("p384SignatureDer.txt")]
        [InlineData("p384SignatureDer101.txt")]
        [InlineData("p384SignatureDer102.txt")]
        [InlineData("p384SignatureDer103.txt")]
        public void testDerLengthClasses(string name) {
            byte[] der = EllipticCurve.Utils.File.readBytes(fixturePath(name));
            Signature signature = Signature.fromDer(der);
            Assert.True(Ecdsa.verify(message(), signature, p384PublicKey()));
            Assert.Equal(der, signature.toDer());
        }

        // S15
        [Theory]
        [InlineData("secp256k1")]
        [InlineData("prime256v1")]
        public void testExistingCurveDefaultStaysSha256(string curveName) {
            PrivateKey privateKey = new PrivateKey(curveName);
            Signature signature = Ecdsa.sign(message(), privateKey);
            Assert.True(Ecdsa.verify(message(), signature, privateKey.publicKey(), "sha256"));
        }

        private static void assertNonceWidth(string hashfunc) {
            PrivateKey privateKey = p384PrivateKey();
            CurveFp curve = privateKey.curve;
            byte[] digest;
            using (HashAlgorithm hash = hashfunc == "sha256" ? (HashAlgorithm)SHA256.Create() : SHA384.Create()) {
                digest = hash.ComputeHash(Encoding.UTF8.GetBytes(message()));
            }
            BigInteger z = EllipticCurve.Utils.Integer.numberFromBytesBE(digest, curve.NBitLength);
            for (int i = 0; i < 16; i++) {
                Signature signature = hashfunc == null
                    ? Ecdsa.sign(message(), privateKey)
                    : Ecdsa.sign(message(), privateKey, hashfunc);
                BigInteger k = EllipticCurve.Utils.Integer.modulo(
                    EcdsaMath.inv(signature.s, curve.N) * (z + signature.r * privateKey.secret),
                    curve.N
                );
                int bits = Math.Min(
                    EllipticCurve.Utils.Integer.bitLength(k),
                    EllipticCurve.Utils.Integer.bitLength(curve.N - k)
                );
                Assert.True(bits >= 320, "nonce has " + bits + " bits");
            }
        }

        // S16
        [Fact]
        public void testNonceAndKeyWidth() {
            assertNonceWidth(null);
            int widest = 0;
            for (int i = 0; i < 16; i++) {
                widest = Math.Max(widest, EllipticCurve.Utils.Integer.bitLength(new PrivateKey("secp384r1").secret));
            }
            Assert.True(widest > 256, "widest secret has " + widest + " bits");
        }

        // S16b: RFC 6979 step h, the candidate spans several 256-bit HMAC blocks
        [Fact]
        public void testNonceWidthWithNarrowHash() {
            assertNonceWidth("sha256");
        }

        // S17
        [Fact]
        public void testHedged() {
            PrivateKey privateKey = p384PrivateKey();
            Signature first = Ecdsa.sign(message(), privateKey);
            Signature second = Ecdsa.sign(message(), privateKey);
            Assert.NotEqual(first.toDer(), second.toDer());
        }

        // S18
        [Fact]
        public void testLookup() {
            Assert.Same(Curves.secp384r1, Curves.getByOid(new int[] { 1, 3, 132, 0, 34 }));
            Assert.Same(Curves.secp384r1, Curves.getCurveByName("secp384r1"));
            Assert.Same(Curves.secp384r1, Curves.getCurveByName("p384"));
            Assert.Same(Curves.secp384r1, Curves.p384);
            Assert.Equal("P-384", Curves.secp384r1.nistName);
        }

        [Theory]
        [InlineData("secp384r1")]
        [InlineData("p384")]
        public void testNewPrivateKeyByName(string name) {
            PrivateKey privateKey = new PrivateKey(name);
            Assert.Same(Curves.secp384r1, privateKey.curve);
            Signature signature = Ecdsa.sign(message(), privateKey);
            Assert.True(Ecdsa.verify(message(), signature, privateKey.publicKey()));
        }

        // S19
        [Fact]
        public void testPrime256v1() {
            PrivateKey privateKey = PrivateKey.fromPem(EllipticCurve.Utils.File.read(fixturePath("p256PrivateKey.pem")));
            PublicKey publicKey = PublicKey.fromPem(EllipticCurve.Utils.File.read(fixturePath("p256PublicKey.pem")));
            Assert.Equal("prime256v1", privateKey.curve.name);
            Assert.Equal(publicKey.point.x, privateKey.publicKey().point.x);
            Assert.Equal(publicKey.point.y, privateKey.publicKey().point.y);
            Assert.True(Ecdsa.verify(message(), signatureFile("p256SignatureDer.txt"), publicKey));
            Assert.Equal(privateKey.secret, PrivateKey.fromPem(privateKey.toPem()).secret);
            PrivateKey fresh = new PrivateKey("prime256v1");
            Assert.True(Ecdsa.verify(message(), Ecdsa.sign(message(), fresh), fresh.publicKey()));
        }

        // S20a
        [Fact]
        public void testUnregisteredCurveWithSecp384r1Oid() {
            CurveFp curve = freshCurve(Curves.secp384r1, new int[] { 1, 3, 132, 0, 34 });
            Assert.NotSame(Curves.secp384r1, curve);
            PrivateKey privateKey = new PrivateKey(curve);
            PublicKey publicKey = privateKey.publicKey();
            Signature signature = Ecdsa.sign(message(), privateKey);
            Assert.True(Ecdsa.verify(message(), signature, publicKey, "sha384"));
            Assert.False(Ecdsa.verify(message(), signature, publicKey, "sha256"));
            Assert.True(Ecdsa.verify(message(), signature, publicKey));
        }

        // S20b
        [Fact]
        public void testCurveWithoutOidKeepsSha256() {
            CurveFp curve = freshCurve(Curves.secp256k1, null);
            PrivateKey privateKey = new PrivateKey(curve);
            PublicKey publicKey = privateKey.publicKey();
            Signature signature = Ecdsa.sign(message(), privateKey);
            Assert.True(Ecdsa.verify(message(), signature, publicKey));
            Assert.True(Ecdsa.verify(message(), signature, publicKey, "sha256"));
        }
    }
}
