using System;
using Xunit;
using EllipticCurve;

namespace StarkbankEcdsaTests {

    public class TestPrivateKeyDer {

        // The DER of files/privateKey.pem in the form PrivateKey.toDer() produced before the
        // BIT STRING fix (commit 452ed20): the public point sits in [1] as a1 42 00 04 ...,
        // with no 03 tag.
        private const string baseFormDerHex = "30720201010420cc2e094d893b178fee79f2897979dca38207fde57482261519e39c825fee7651a00706052b8104000aa1420004cacbf6303d1fc2c65108cb4bde91753c590457a4fbb6a0bcf23c60b9d4ec9654d37f7329d89635f533016f1f6f8fa7418a92cd3749318c439bbbb162bf6573c2";

        // Absolute path from the test binary, independent of PathFixture's working directory.
        private static string fixturePath(string name) {
            return System.IO.Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "files", name);
        }

        private static string keyPem(string name) {
            return EllipticCurve.Utils.File.read(fixturePath(name));
        }

        private static byte[] fixtureDer(string pem) {
            string keyBlock = pem.Split(new string[] { "-----BEGIN EC PRIVATE KEY-----" }, StringSplitOptions.None)[1];
            return EllipticCurve.Utils.Der.fromPem(keyBlock);
        }

        [Theory]
        [InlineData("privateKey.pem", "secp256k1")]
        [InlineData("p256PrivateKey.pem", "prime256v1")]
        public void testToDerMatchesOpenSsl(string name, string curveName) {
            string pem = keyPem(name);
            PrivateKey privateKey = PrivateKey.fromPem(pem);
            Assert.Equal(curveName, privateKey.curve.name);
            Assert.Equal(fixtureDer(pem), privateKey.toDer());
        }

        [Fact]
        public void testBaseFormDerStillParses() {
            byte[] der = EllipticCurve.Utils.BinaryAscii.binaryFromHex(baseFormDerHex);
            Assert.Contains("a1420004", baseFormDerHex);
            Assert.DoesNotContain("a1440342", baseFormDerHex);
            PrivateKey parsed = PrivateKey.fromDer(der);
            PrivateKey expected = PrivateKey.fromPem(keyPem("privateKey.pem"));
            Assert.Equal("secp256k1", parsed.curve.name);
            Assert.Equal(expected.secret, parsed.secret);
        }
    }
}
