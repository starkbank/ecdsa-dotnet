using System;
using Xunit;
using EllipticCurve;

namespace StarkbankEcdsaTests {

    public class TestPrivateKeyDer {

        // Produced by running PrivateKey.toDer() of commit 452ed20 (before the BIT STRING
        // fix) on files/privateKey.pem: the public point sits in [1] as a1 42 00 04 ...,
        // with no 03 tag.
        private const string baseFormDerHex = "30720201010420e0ef66e4b7e3015bb745f9dfe3f91274a3ead3237d52b4d5d0f57600c7d36473a00706052b8104000aa1420004fe7bc7bbf49041aa2cf535258d0b14b8a235e59af949a6cfadbc2d6df4ffe34f2b915573abcbc08ac6c1466a5e4511178f96a883f32af11add632ef95bdabf22";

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
