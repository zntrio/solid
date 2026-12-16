// Licensed to SolID under one or more contributor
// license agreements. See the NOTICE file distributed with
// this work for additional information regarding copyright
// ownership. SolID licenses this file to you under
// the Apache License, Version 2.0 (the "License"); you may
// not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

package cwt

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"

	"github.com/veraison/go-cose"

	"zntr.io/solid/sdk/compsig"
	"zntr.io/solid/sdk/jwk"
)

// -----------------------------------------------------------------------------
// Draft test vectors
//
// Verbatim constants from draft-ietf-jose-pq-composite-sigs-07 Appendix A.2
// (COSE): the vector composite private keys (all-zeros ML-DSA seed plus the
// trivial traditional component), the composite signatures, and the kids,
// for ML-DSA-44-ES256 (-54) and ML-DSA-44-Ed25519 (-58).
// -----------------------------------------------------------------------------

const (
	vecCompositePriv54 = "000000000000000000000000000000000000000000000000000000000000000030310201" +
		"0104200000000000000000000000000000000000000000000000000000000000000001a0" +
		"0a06082a8648ce3d030107"
	vecCompositePriv58 = "000000000000000000000000000000000000000000000000000000000000000000000000" +
		"00000000000000000000000000000000000000000000000000000000"
	vecCompositeSig54 = "2a2fa6272a8cabd04670e6adce8f462c9c905742f528d59012cb6ad1aabe87341df45c39" +
		"c840a5c2007febfbeb0f755becb8d1bfa4bde4b16656cea016f42f8a5cbdc37ff388b419" +
		"a91ffc31680c14744c3e4d6263f7db6a6d1ab6a983bb6ff35ad62e388b59508913a786ce" +
		"0fb39d8badbca771021afd7df255002a5ba3dd9c0da9b2850a816913c3ef3b353fb24e62" +
		"94287b7d0799d01056e4ef23aaffb68e10a3df96b90ab38d2d4b5e6373d8f321f8c2ffd0" +
		"a9fc672f8d0bdb677e39ce5dc1a3ae817cc1b6bc033bc0fdfea2dba7cd24558bddd594f9" +
		"6c8b21f206b7f2bf64b094f829f54f57be1357c3c610e406250f4a689cf00b23f4107b1c" +
		"07062e55b18a73c9ec282abccee312f05a4c057e517647f13593ce6455f1ee721ac7099f" +
		"6bb42f61b8cef0d8faebfa2924a48f2210b25ea1b9daeb698d7d96a3348e921b84b98d9f" +
		"b78111c174aa8f234eb06f02e78a662c2f76302022be516f9012edbf26b07b9ee6086d8e" +
		"5b549d2a953cd35f9a27ad89bbc2747471d38383e4e53c2bcddb293fa2807b9baa18d37f" +
		"8729dad3ee86ff0efa8fe7750eda6d48e838b70a94e6b062f402afdb7089bbe24ebd81cf" +
		"df0bd73b38c188a9e66bafc3dbe622883d4427c276fd3b101add92294fbee3cf4891022e" +
		"0899446d76e1c6b20f848965f7fa8bfff642c75a3975b8f4317f528ca46d3c08bef2d586" +
		"be15bf684619017c411dcbbefa7333c834f25a137dba319e24b89479a84357765be4be74" +
		"063d9172a1cf2891594b5de34aed7a387ca6928d538e0daf4cfda698545f7ec2a71635a7" +
		"f086e7e342950000a6ce46cf8c52f8139bddb9288cd0e4130b3e90422bc9f464fe045379" +
		"5156f0cd62721e9cc831cc2a9ec0558feb4fa79c1b2b8442b55d9d827e085119afef0c8a" +
		"6706fba58117c4e5c77f1fe1f766c54f0cd789e383479418c5968230d5f86d319d97a009" +
		"c35c6288c6ac6b7846b3dcc3b9daae92c77590172b77e0ff9258faec938c9996a10d82cb" +
		"aec999c08a05ee0244002c2383bd110b8ad7218cada06646455de2afc247b72396196152" +
		"3b5633fb00bc46aac1bb2a2670ac0cb5e79e4335728535c78374dfbafbced9c8a65d01f2" +
		"0435d0500d3622dc74ff528cbae4926080c83e4879a0887e168db95c59e85489b0a01463" +
		"99231f40fe9d965908d9f685827d0393a74edf8bf6bc015ab4071dbdfa9e1157db6b63d9" +
		"35144c481966037a464875fff90555c3d055ac8b39b996d3794fc264dd2a334e7a0ec253" +
		"986e283e36c4346e93f97b4f7e62015d72be5352dcc03771c4b4b48581367f26296645dd" +
		"1c886b166b7d91bb8ece9e50a42d86bf22855cdd8c190042b502c5d22c7f1f473b25d2c1" +
		"b5412efaaf5c195c37846bd455c783f9083e46a28a2fcbaeb39a792675ff31431d51a138" +
		"71091a0c35844904aff57288f076636ca826142943837c0ebe5ad0c3210a89d88655c179" +
		"2c0704dca97bce5b144d3e946100c626d352a1e17e24717fe4478bd9901b0df9fd5eda7e" +
		"efb1a582732f3a33cfa7df15234b59cacf868e1141cb22442e8ccbe970d842b7d1dfe2d6" +
		"ca1e4ed8ccd0f4fbd8d1799177b6c2ef210602b1dd9033ae899c52137937d1538875b152" +
		"dd05357842dd0087325ec0b5343335174968b5b2f15b76db936b6db29bd79e35ed9eb057" +
		"5375a884a3efd57bac1449699b93fe186e0cc6e43b3d0d3e2973033bfeaf2e1803798b08" +
		"7b049ce8a2c7a2156d1b3a16dde288a158bc740afa154835ef7d1b5e6dddbcaafbaf2c49" +
		"0a0bf08a14b69c871576aa370d43cdcb9a0e346a4b79f740a8f0168d95c9e2d684ec6759" +
		"d0302d5346803252bda5bee8d64dee39e1686c90a293fb8c2bfedfdc00778141b362e522" +
		"827a26f3c095ccce0680d7b86b7650cd40f94b272dec01e58da108b0312de29b738b04f2" +
		"6034515a35e4235f92b877c5fb64494b54c9e1f8005140ae73b0d60d8ca0f234ae6de7de" +
		"ec60867ed3eb04b08602b313c99f69a9497e9a65fb574e1a2e749724fbdea47f58192e96" +
		"17e90afb5a88681042591aa092acbaaf68424287651bca7b1a35fab63936c85c440be4aa" +
		"5a5b86425d7117c6f3a51d499dbf42148cec7dd877733adf30e1c23be878715e58b35382" +
		"95b02138144b70398bff8124fe2d4931339769e24e563c89d75870ffccedb1fd1d5b2eaa" +
		"2adac94fdf1660dd272513b28b7a2aa8266117e058800dafc46fb20de541d275804933e9" +
		"e30f5beb5bffa36f4665ba334bf88214672a95a104b1877f74ca9b0a18ec2c0769c67871" +
		"eae04b5b9820fa4e6742c37e1ad126a323e28c6c83c2182390297aa304fe8c0b21c85713" +
		"fbf94f19a20948166c1b5fe68371b509e693fbcfc750aa84eff2608a4d1083647eab2af2" +
		"a074f475732e5fc667c97f1d7374fab7b54897204d61e4f6de7b949a4a8580407f877056" +
		"cb6eee57c95e566fb8f8eb25387f52beacd85813ab6dc779f9b92b278ee414ff643ae3bf" +
		"4c4c449ff35392d5b9e9cd914d1eabfa043ac33d9312ce5b9a82dd04eb0491c4584a711c" +
		"386b78d8e86705c1c07db3cd5a53a3e4ce340f9a178a6107eadf883d2ee481ee3c84b73d" +
		"37d85332b344d235a0ab1cdeb513875949a5948f918b1243f43c90b135bc8c4867f53348" +
		"f563f660efb44401f0aa72e90ddefe657521a382adb5b6100feea242349b70ceff91391e" +
		"2ad922fb50842a8fdb8a276e9f3e5601b8fe27979afd40b1039eaa6b580d672d0a742416" +
		"2f4a50bd517fe4d33a9cf6d6889895c92aea189b18f6505dd72b9434d2a819e5dd62eae2" +
		"a3fa26e3211e26c7d8751d4fec2304e13839ead9e006d9ba3bbf4a2789339eb2fd974742" +
		"acfecdd9420d3eb68ee031e9d7ad0ca8ab508d9776f2a60e804d0aacad590f60bc864b04" +
		"2b0b1e1d90e653bb5171d9637b551b0a04b257866ce2a9830f6822c6f56ba8ee1705e527" +
		"cd5536a09e71acde5faf65e8ce9d3660cd5d4a6e6554c74212b01b4baaae32392dc91be9" +
		"fd764844b7509f7b81c5a54c8ffaba91bc8a9f9adb85f46f15a85662adbabf3320164640" +
		"e5df7d3e1388fd9503ad5f5b43f2945c5cdca8cf7f25299ca5b661042fef8a9d3abe25c5" +
		"2003676df0ecda149810dc0feb0e815027994bd1d7b61d80af71b48f22fa709ae8fc80fb" +
		"c0ead415303d830bea2b10d2f2df077635f7bb9d31ab14e1286e1b4fd20016b869c7fef9" +
		"06d6c257148f6bf73d32952b66267b90723e4252d49aadeed1ef89149b684f9747474b8d" +
		"8224afaca962a94c76ead84b91c21fb10c4c3b125c1915978390b525c70105472333393d" +
		"4e5a6d76777da1a8c7d3d7dee3e9ebf609115584868a979fd4effb011d232931437f929a" +
		"a9b6bde8020a12172f344b516e7e9fa5b1b6000000000000000000000000000000000000" +
		"00000000141f2c3a3044022064010778b5547a4484130febea0dfaabf646d09792c8d5c0" +
		"cb56010da02c11380220518ecbda4c8af10b5add5af991ed33c9e21ef22c2d0e6aa93a90" +
		"bbefd410cb69"
	vecCompositeSig58 = "7bf842d2aeec91023285382a0ae33a7fbef2fab0c92372dfb9b220f95ee192b6a483f66d" +
		"e8027a387cb3f7bd8cdfb49b1d50d6dd8c04bf899fa38923dc4e764ce850cfc0e6642040" +
		"612d548a129594a428c7aeb03b5779ef37ab15022d50494d740a4342f7fe9155e7131e2a" +
		"a9af637faba2d3a52f94af4764421a4cbb9e484996a32b5a98deca539b6c30a496ed3d98" +
		"c7812de1b035fc8ec9cb13a24705fa00cbeb66c372a6701574f72484277a2094d7232164" +
		"ff466dd3421a4e54ad55937c73214643cd205790f50da8bb30256c6bd85d422869b02c7d" +
		"765501fb306a74b16b70c0dc339a15026181abcb4cae0e00b88d94a732988e3c50eeff8f" +
		"00207eeb8bc1af4a15bf0328160fcea5449b65515969f27b0d45515403166cce0f34857f" +
		"2db9667f0dcdcd7218aca465d4c0d30f903c09c568f6a33ec4da71a9dac435f2c05acbda" +
		"1717335d5fe183a468321d288401ad1b4f0d5d5f8b2450787de3be2c5d0a910d343d4e12" +
		"3b364f09be66334d6f2de011de4bdcefcd41f0ad23e40d5b54fc62a62519f302c6d6bc00" +
		"96eaae6e495d49b5550b91d2035ddd7ad5ac528476267420bdc315ecf1f7d256c0b7018c" +
		"ce2d4df032ef278c99af0298cb5782760f076a7533acde36c349c0dd9073eb2d313b14ae" +
		"d75f47df6bf4630cb3a94d6f83f26f09139199fcfea3286eec1da738d8451a4fca5fd02d" +
		"eb719bec2864bcdbdbfbc727ab94f7b6fca8abddfc073695ba1676fbae7950ba4f853a45" +
		"4a30441ff5405b306326f461caf9fc5d5a7dd31fc8282590f4196290eb17a98787a4df7c" +
		"d3537870056271c7c300c2436980932acab502607aecfb3bd371dcfb5d2707a046138239" +
		"e487247e12f7576fc7092c3a77835a0e32b06bcb26e21272a03898156dc55c4c751cee57" +
		"b3662478884f5d711abe979370a52f5b7c292a90ceca4fa2c2fda5aa0bc87719080e16d3" +
		"617a7f29776a7f57e6b4ccecdceb1db8be05d9482ba720cb0cb586b3140209ab51f0f74a" +
		"e38a0bd141bcf1bbecabd2196af08dd18aec1377d8bd62885611c9f4e3da2c657ec47649" +
		"cc9cc310aef02329589cd1a6e0d852e1829e37cf4e453451818155b981e46f8f8efa3297" +
		"2d5b4ae01561b1ca50dc550a069108bec43c2fc63205b960f191b6a87dfed40ad5d04781" +
		"09314c609db6634a414a6da9474defae417e008c140977bab0165584b9cd794763946163" +
		"726ac885fd45884be8f4a0a34213e447c91722a0268887f2e6dae5b74b82761ac21ac7fc" +
		"3760818bb1dbf42937459967a454f24296b9bc58438384cbfa4cfd4747ec124acebe964f" +
		"99a72860b27e812ef8020ff28485adf1b81687e4d157a3f8604cfb7b16af79fa3f7e94cb" +
		"b07724809d4eca6ff5f9bf3103c14cb6c7801c609c4f63ff53cf0fbee3dc551e55362580" +
		"b350c8b72fdc5830319ee806a6df4f8315b3ea7e49b59a7019b0533859eb11a343e03eef" +
		"c646e532b35ff794c068c5946fd4d9a70da948eb4f355536940292e9acbfe250952ad0fa" +
		"082a5c7889fc0ca53af6d538cf8585346f1890c1b6fea61095cdf7bb2bc18f7ea84b41f7" +
		"c1795755a63115d4d4549f63ef31bc909972b98a36bdbfe502a5375abf04f32b1ff957b6" +
		"5d70069d0b2a72218fda913c2b999728e2ad3fcfcd9e71aef1395d37fbf56ec83432ef0f" +
		"177dec6e328bca2455275c9db5b81c29726263d96a2823c72d0026100bd6f5d0a596ff03" +
		"ef0a1193953421c7a6a1f3c9472dcc1e7091c6fc07e77b5b70e64e3fbe98769731de1599" +
		"3de329d69174698dc3c5513cf8ae10a5b96f4f539a58fc791969614d792c3fb5b710187b" +
		"38cd08a2c5b3dd2d7f6424cb0d72a1af458d0ac388680e8a3a4c005a00fb5ae34e23cb82" +
		"84c14abdf8c3e91be32b805f861a70c1ba1d1efad90c8c841572e26cecc4e481680ef33d" +
		"d41186830e2847b9fb44694c33f431c7402e054bb566133b704a851c5796561212acad6a" +
		"082357a8905e214c940a8cc90fca25b800cd96c96e1e53895bd08af925db209e3a3bb2a8" +
		"cce3d753494d18c9d856efea5084d7bf9a0c6c1096a89a83239d5bd182864834788c6f72" +
		"356d9c54f439f399268408d9f364922b662054cbca457b3d5ee9fef4caac65896b8a39b1" +
		"14b90ff5291aaea1b75187e538b8fdf78f11ef80ba95a1c3846874856e60559a16eb5497" +
		"d810ba46053ceee6b2b215bb69879a604ba6d99cb7aba7c485724436cd13ef97175a7de0" +
		"8e8ae47b0f3a50293dcf6b3c69325a11df9c03b51e405f271446444b05b5bda324fee494" +
		"0c15341b6a3cd76d992767a0eaa5d8d1dbeb0bda853d4e8023c56409e054cc5a020a1026" +
		"07d827dd08ce54a45b4b97d85b491b2a31f9d563af92fab9de2ae20ca18d81bedd023543" +
		"0b3c2bc8cf6bb81373d2e4fdd21a4c5a9350f3b83eb88afdf8423b9005795ca0c7512ff1" +
		"a849cbf5b1118409f4330bc7b09879233f79b489dfb2ac50b660ffe8246677fbda1dfe2b" +
		"828a74a225357a5c2683302827317a31ade37320476f4d4afa7abc65894539e2cda388ee" +
		"1a917d802afb3eccedb715d596243017baf1775b49b131b213cbcc36bf42dd63946f6d6c" +
		"477da79982dee0bee695430a5d9847326a8bdbe1f1293768a412340f280e6b360f86dd2b" +
		"cd425b7f9238068826ea21d14d558eb70d884e5a471812a4bc1cfa900e32e80ce7b2a88c" +
		"ca93cd5db80e899fd197b5184fac8beacb4dfbc6ce3cdc1d3e8381ab6474b09973dbe69d" +
		"8c9a2083671f1ebaad40b4efde4a22586e8747bd231ea427da9c3e9a4cf6eac893ea82bf" +
		"db84dbab6d7b60bd2819627c00e82e8292f4cafba88935b2527829e479e7be7bb4736215" +
		"b123fa750f98b8cff289537d100e436bc9b4643caaff0983d133ce334a416459af68110b" +
		"0d5352b9aa8720dfaf44692b57382a394e4bec301fee4ed8b7db430a86d224b7dfa1e1df" +
		"a234538852e10f7c3f82d044fe73c8008aebf761e88a82f01bb8c57c6cf5b3112728a3f7" +
		"dca160d7b6bfa91b337d914ee3166f554689a95a2331b3c9360801de5546e4ec496c1940" +
		"cd23dcd93598dbb73d04d8341f806637972c24b89e9f7f85caefc77ff086023a51fd670a" +
		"c7d3807c1525cfa0dbfb30900206338301f60a93ce6340a98bad1f0d4cc986079cc9579a" +
		"2073f878c42f9d259d0ca9562f9010f6be24d0040ad44ac9eac55bb90f8016486e7cf204" +
		"a071b4460adb74c7adf02a27aba12e87848e4336ff57cb5e9643e48d842deba1a5d3bfe9" +
		"83a00c19163a36a2bd48628078300cf990f2d0c8905634b07640d2ca2a3e3dd7022b7f8a" +
		"8b9fadceff0c104d555c7e96a4bcc7ecf9fd0914222b2e4269788a99a0a7b3e8ec0b1423" +
		"33415760969e9fa9b4bcbec0cdddf7000000000000000000000000000000000000000000" +
		"0000000009162537cf4678188930aa96722ddba92e7e4ccee2b4283e90c186ee88b19822" +
		"430c715b5bfa062e3c144c76a71a8d7f744fd4c14b7104f81d731dceac646ca0f80ce90c"
	vecCompositeKid54 = "08e7acdb81ec1e3e"
	vecCompositeKid58 = "b930f85dd9be4a04"
)

// -----------------------------------------------------------------------------
// Draft Appendix A.2 COSE vectors
// -----------------------------------------------------------------------------

// TestComposite_COSEVectorES256 verifies the draft Appendix A.2
// ML-DSA-44-ES256 (-54) COSE_Sign1 vector through the external composite
// verifier: the vector signature must verify over the vector payload with
// the vector key, and the protected alg header must carry -54.
func TestComposite_COSEVectorES256(t *testing.T) {
	ck, err := compsig.DeserializePrivateKey(compsig.MLDSA44ES256, mustHex(t, vecCompositePriv54))
	if err != nil {
		t.Fatalf("DeserializePrivateKey: %v", err)
	}
	jk, err := jwk.NewCompositeKey(ck)
	if err != nil {
		t.Fatalf("NewCompositeKey: %v", err)
	}
	verifier, err := CoseVerifierCompositeForKey(jk)
	if err != nil {
		t.Fatalf("CoseVerifierCompositeForKey: %v", err)
	}

	// Assemble the vector COSE_Sign1 from the draft components.
	msg := cose.Sign1Message{
		Headers: cose.Headers{
			Protected: cose.ProtectedHeader{
				cose.HeaderLabelAlgorithm: AlgorithmMLDSA44ES256,
				cose.HeaderLabelKeyID:     mustHex(t, vecCompositeKid54),
			},
			Unprotected: cose.UnprotectedHeader{},
		},
		Payload:   []byte("hello post quantum signatures"),
		Signature: mustHex(t, vecCompositeSig54),
	}
	raw, err := msg.MarshalCBOR()
	if err != nil {
		t.Fatalf("MarshalCBOR: %v", err)
	}
	var parsed cose.Sign1Message
	if err := parsed.UnmarshalCBOR(raw); err != nil {
		t.Fatalf("UnmarshalCBOR: %v", err)
	}

	if err := parsed.Verify(nil, verifier); err != nil {
		t.Fatalf("vector COSE_Sign1 verification failed: %v", err)
	}

	// Protected alg header carries the composite COSE value.
	alg, err := parsed.Headers.Protected.Algorithm()
	if err != nil {
		t.Fatal(err)
	}
	if alg != AlgorithmMLDSA44ES256 {
		t.Errorf("vector alg = %v, want %v (ML-DSA-44-ES256)", alg, AlgorithmMLDSA44ES256)
	}

	// Vector payload is the well-known test message.
	if !bytes.Equal(parsed.Payload, []byte("hello post quantum signatures")) {
		t.Errorf("unexpected payload: %q", parsed.Payload)
	}

	// kid in the protected header matches the vector key kid.
	if kid, ok := parsed.Headers.Protected[cose.HeaderLabelKeyID]; ok {
		if !bytes.Equal(kid.([]byte), mustHex(t, vecCompositeKid54)) {
			t.Errorf("vector kid mismatch: %x", kid)
		}
	}
}

// TestComposite_COSEVectorEd25519 verifies the draft Appendix A.2
// ML-DSA-44-Ed25519 (-58) COSE_Sign1 vector through the external composite
// verifier.
func TestComposite_COSEVectorEd25519(t *testing.T) {
	ck, err := compsig.DeserializePrivateKey(compsig.MLDSA44Ed25519, mustHex(t, vecCompositePriv58))
	if err != nil {
		t.Fatalf("DeserializePrivateKey: %v", err)
	}
	jk, err := jwk.NewCompositeKey(ck)
	if err != nil {
		t.Fatalf("NewCompositeKey: %v", err)
	}
	verifier, err := CoseVerifierCompositeForKey(jk)
	if err != nil {
		t.Fatalf("CoseVerifierCompositeForKey: %v", err)
	}

	msg := cose.Sign1Message{
		Headers: cose.Headers{
			Protected: cose.ProtectedHeader{
				cose.HeaderLabelAlgorithm: AlgorithmMLDSA44Ed25519,
				cose.HeaderLabelKeyID:     mustHex(t, vecCompositeKid58),
			},
			Unprotected: cose.UnprotectedHeader{},
		},
		Payload:   []byte("hello post quantum signatures"),
		Signature: mustHex(t, vecCompositeSig58),
	}
	raw, err := msg.MarshalCBOR()
	if err != nil {
		t.Fatalf("MarshalCBOR: %v", err)
	}
	var parsed cose.Sign1Message
	if err := parsed.UnmarshalCBOR(raw); err != nil {
		t.Fatalf("UnmarshalCBOR: %v", err)
	}

	if err := parsed.Verify(nil, verifier); err != nil {
		t.Fatalf("vector COSE_Sign1 verification failed: %v", err)
	}

	alg, err := parsed.Headers.Protected.Algorithm()
	if err != nil {
		t.Fatal(err)
	}
	if alg != AlgorithmMLDSA44Ed25519 {
		t.Errorf("vector alg = %v, want %v (ML-DSA-44-Ed25519)", alg, AlgorithmMLDSA44Ed25519)
	}
}

// TestComposite_COSERoundTrip proves the full CWT signer/verifier path with
// a composite key: a composite AKP key is signed through DefaultSigner and
// the resulting COSE_Sign1 verifies through DefaultVerifier.
func TestComposite_COSERoundTrip(t *testing.T) {
	ck, err := compsig.GenerateKey(compsig.MLDSA44Ed25519)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	jk, err := jwk.NewCompositeKey(ck)
	if err != nil {
		t.Fatalf("NewCompositeKey: %v", err)
	}
	if err := jwk.AssignKeyID(jk); err != nil {
		t.Fatalf("unable to assign kid: %v", err)
	}

	claims := map[string]any{"iss": "https://as.example.com", "sub": "someone"}

	signer := DefaultSigner("at", AlgorithmMLDSA44Ed25519, func(ctx context.Context) (jwk.Key, error) {
		return jk, nil
	})
	raw, err := signer.Sign(context.Background(), claims)
	if err != nil {
		t.Fatalf("composite CWT signing failed: %v", err)
	}

	jkPub, err := jk.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	set := jwk.NewSet()
	if err := set.Set("keys", []jwk.Key{jkPub}); err != nil {
		t.Fatal(err)
	}
	verifier := DefaultVerifier(func(context.Context) (jwk.Set, error) {
		return set, nil
	}, []cose.Algorithm{AlgorithmMLDSA44Ed25519})
	var out map[string]any
	if err := verifier.Claims(context.Background(), raw, &out); err != nil {
		t.Fatalf("composite CWT verification failed: %v", err)
	}
	if out["sub"] != "someone" {
		t.Errorf("claims round-trip lost sub: %v", out)
	}

	// An ES-only allowlist must reject the composite token (fail closed).
	ecOnly := DefaultVerifier(func(context.Context) (jwk.Set, error) {
		return set, nil
	}, []cose.Algorithm{cose.AlgorithmES256})
	if err := ecOnly.Claims(context.Background(), raw, &out); err == nil {
		t.Error("composite token must be rejected by an ES-only allowlist")
	}
}

// TestComposite_AllowlistExtension proves the signer allowlist covers the
// five composite COSE values alongside elliptic curves, and rejects the
// removed pure ML-DSA values.
func TestComposite_AllowlistExtension(t *testing.T) {
	for _, alg := range []cose.Algorithm{
		cose.AlgorithmES256, cose.AlgorithmES384, cose.AlgorithmES512,
		AlgorithmMLDSA44ES256, AlgorithmMLDSA65ES256, AlgorithmMLDSA65ES384,
		AlgorithmMLDSA87ES384, AlgorithmMLDSA44Ed25519,
	} {
		if err := EnforceAlgorithmAllowlist(alg); err != nil {
			t.Errorf("algorithm %v must be allowed: %v", alg, err)
		}
	}
	for _, alg := range []cose.Algorithm{-257, -37, 0, -48, -49, -50} {
		if err := EnforceAlgorithmAllowlist(alg); err == nil {
			t.Errorf("algorithm %v must be rejected", alg)
		}
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestComposite_SignerRejectsPublicOnly proves the composite signer path
// fails closed on a public-only key.
func TestComposite_SignerRejectsPublicOnly(t *testing.T) {
	ck, err := compsig.GenerateKey(compsig.MLDSA44ES256)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	jk, err := jwk.NewCompositeKey(ck)
	if err != nil {
		t.Fatalf("NewCompositeKey: %v", err)
	}
	jkPub, err := jk.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}

	signer := DefaultSigner("at", AlgorithmMLDSA44ES256, func(context.Context) (jwk.Key, error) {
		return jkPub, nil
	})
	if _, err := signer.Sign(context.Background(), map[string]any{"sub": "alice"}); err == nil {
		t.Error("signed with a public-only composite key")
	}
}
