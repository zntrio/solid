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

package compsig

import (
	"bytes"
	"crypto"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// -----------------------------------------------------------------------------
// Draft test vectors
//
// Verbatim constants from draft-ietf-jose-pq-composite-sigs-07 Appendix A.1,
// Figures 1 (ML-DSA-44-ES256) and 2 (ML-DSA-44-Ed25519): the all-zeros
// ML-DSA seed, the trivial traditional component key, the JWS, and the raw
// message representative / composite signature / composite public key.
// -----------------------------------------------------------------------------

// ---- Vec1 ----
const (
	Vec1Seed   = "0000000000000000000000000000000000000000000000000000000000000000"
	Vec1ECDSAD = "0000000000000000000000000000000000000000000000000000000000000001"
	Vec1TBS    = "65794a68624763694f694a4e54433145553045744e44517452564d794e5459694c434a72" +
		"615751694f694a69536a68685154646153584e4957553548596a5248566d464a65485677" +
		"6555684d62555a4f64565578616c526f654846425745737755326c76496e302e5358516e" +
		"6379426849475268626d646c636d39316379426964584e70626d567a63797767526e4a76" +
		"5a473873494764766157356e4947393164434235623356794947527662334975"
	Vec1MPr = "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d50" +
		"5349472d4d4c44534134342d45434453412d503235362d53484132353600ba9670882b83" +
		"15b4c583eafaeb079e0488fc557aba239ba5f9f562fea63fee52"
	Vec1Sig = "9f8946f6a92244c92d46907050ed94fc6e663fbb64d557fb9cd5ffd0e5f7f7c3c3933d30" +
		"9aa1e0a8ba1d5eb544984ae8703900b52bac18e10af8c44874fee657feafcb8b235dffd4" +
		"ddc6f20e24eef1ff63d768cfc63143eedb31fbe2dde632e2682704d7bba269c4bfc348d0" +
		"68e840ebc9f3f44b79535e907c334b94ff64d6928bbb030510ca09f3278d388cef9aedc0" +
		"dda66d0fadfef20557de33469e0c680dc4b192b0dd788335afa366bef6defd925a221718" +
		"3c09b239bb6617d51b4a6d52a8bee560187b90e9cadbaf033a3e1c1bde749ca8db4bce1f" +
		"45fca665ffb26f54a5736e033898f9e0f19ee8a1f9c1d724522fa8d8cdd68e603d572c08" +
		"90c3a9288ce2a8f0b48477ba45cd95eae43d7395e0741a6d4f10ea93c47fbb9964e7585d" +
		"2079360b9a5dfd59d910813d916ca6e0c7af70b710903e8a2c0f8a9039aaa083a22d003d" +
		"c33cbe0b61154f05c52a4582ec804d2860571d735503d5e635d71336ba0ced1455bded8c" +
		"8ccf4ce6e102425f25e86e5173dcec724f4fba271145cd3deffd8be9f3d0fc2a0767e30a" +
		"f62bb47f4fb9b29008eb466290aaa9ebca558b10c5850f24e7d31bcbb31335f90418b5b3" +
		"004d17409ae9cc9f3f7f4211b56093ca4b6fab0a0fb5ff353ab2b3f8c42f5768a2fb1be2" +
		"2a61aa3819ea7008252bf97539019bc016b67b56650aa269a36c30b5a5b33bcd0a3a72a3" +
		"b2cb87862744ca3c0902baf96bc429a484d9bcac95adb216c9d161ce7a43f8a7aa3ca414" +
		"33c361964a88d363c4f5309398119afe56242db2dce463d42755a8a036331b6d7f3a46e0" +
		"f642430272ba06a15e1881849aca950c13cee3373db4d566eb51c2c9c1bda93823a8def3" +
		"fbcaf307aa6a0894f48728127c23e2e8b987b30b223adf6058fc5382d4d01af4168abfa1" +
		"b6fecb44c0bb68cd100e1c8955f338cf79a9c756899fb71f3e0a55d59c77484c9c7c7697" +
		"607ac8b108e0280ea715382d043fa2036ebdebb4d41ca08be91c89fe757a530eb478c44a" +
		"d465fc613b6ab2de968c637a9bd8a65d02f77c7c0447b860fbd9bacb2586a23ba7aa6958" +
		"7bbe7c902e16ae47c68e2811e3cebe1851b021e67e35a677f5ca809f4b511f24a7fcfeaf" +
		"b532d14c3c33eb2fea011b8411128e200431df8d050f3457940a9ecd18d6ffb0143a57b1" +
		"3a9242ccc0e28a63370a10ca294bdfdd61de8e80c234a764c70c9ac0e960fffe0bcb2fe9" +
		"4b87bf98884c9872f600bb2561801c2160e4d9c6ff5cbcbc2ac5fd9cb53759adacc18c14" +
		"251b14947693045b4e2fde71055509fa33273b4a012864e5097d4467a1ebf74706389b46" +
		"8f49e001bb99589f3dbc27f2bb5e28ed76f224c2676f0b110f225c5535519076a649d011" +
		"a9de4ef92e9d3731080926319810a4ca9071a4ce0caeffec138656c2135bf1af1238be6f" +
		"af832cb1344917f83c7f03a3dab2bf80b8d4b21d548bda9df6c8b950831a5e406f9a28c6" +
		"31bbb4edc54f8ec09fc95e76b9ce7088e0963ef2868929dff7f8e3d1dedf6389b63fd4b5" +
		"0b9b0f7383c2d94b9e44782ff87d346496b2dcfb7b6b3d4c63a077b8c30589473bf3e936" +
		"a65e32d6554935c884870850766fdd376b94f96c0d99f47f5e1c62024e3389bfcf200e89" +
		"86bcd46f9ce849aa5c554ca630fe1af10529def6f8e79ac7bd657f574c0c636fb09e2d6b" +
		"82c70c4d0b31ac4108de9fe9031d67a23ceec1cf22c647fbc41706a3746aaf0c5fe8dc0b" +
		"6bc653125d4a03634c2d431420dff2440a816793942aabb5dfda874d138ec38f04bba701" +
		"a2e58b02491a5551024bb56f9f24b6e7d39833173852dd071d16ad135e814c883a7456ca" +
		"122644e241edbe6f9b58dbade8cee344017d34ffa2e742414f97bd471d30c54e4e15f4bd" +
		"944a8cbf077376bad47720bd33764b803c4ae3a8056daba98664a75b9a545333778120c8" +
		"267b69c0ee761ba401d3a2496501f0cf0bb6005c8b5e573873705ed7478b56e57fa1ed36" +
		"af923d6707374acc0cc0f71edd74cecc1abd3fa4d063349873c2d4404c8d3da78daef32c" +
		"859613ad8b800543965ee586757437000fa1bbc55e791981834eea03bfcf649d65dc8152" +
		"dd5d4231f00fb5121d9f4606f8999bb4a01374a6ffefae82757edc72cf2e3b24d0499406" +
		"0c358918c7a246950e38b3f66e7b53c30ddbff7c616e7efb723f79efe0e1f7952ffd8ef8" +
		"30eb25c48e2bac49edd51e111ce53bf464cf91e57b515471d3fe7fb8369df01905b1e96f" +
		"a201ae3c72dad86381461bfdd0e79733a78f27dc050594222eef4a121be947da2319e96b" +
		"6e14c2200c5a949f9e46622f1fa339b61e66491bc6f16912e671a4d2b97063033a7abcbe" +
		"50b2f78a6fe205872ef601dfd55e037283d9f7ba037325a9c5df67f5d69a2f4b98b0266d" +
		"dbd019bb5ae6013c1428cb5096bd890444c0f97280e331e0d379bb2cfe1ba9c8978afe2b" +
		"416fafbdbb55515138a3dfbaa901079feb72521c5eaee3b3b059d1851bb42b35fbeddd72" +
		"c2a9d9f0513052472bda66fa5125e760ac2db649064e9989fb4edeb54df9af0df486550a" +
		"f2903087ede2ac306fbfb801c6dfcff17c3adcd26299c9507611cc91a1ce394e19b52b09" +
		"e00df1d5c80b8d1fb446171d4e9a30f3ea474a5e67f3522013065cf240dc56d28a9a338d" +
		"8794a3734e4c12b9d99121d495573429ec14a39dd96d5997d985b409f43045c6bd772cf4" +
		"cc4b866b859720f99afd05e5a50aee98526c7e9601b3252c5f33ace194e1cbecafd54650" +
		"c8734f07f26d93edaf28cca8cb3c447338d730171bda63c65d7d94c4d12c4ee4f23b9101" +
		"f4431a66845ea1d5cf437dc15d7651c05942b04993b7b0578255209c6831e0875313e64c" +
		"9e88469e1ec846bc1d8f5bec53ccfc19fee972e731b8b81bea00ad35af4ebbddd58a91e4" +
		"32d3f671b41a525bc3b9e9334ea6b81dad9d743cf809ef90949c36b0a6689670ca59e1e7" +
		"08e88bad784a5f85577da272c792e7cf9fca2a965fe00ba67f8702fc3cf6156f4e7ee58b" +
		"9deeb6be59727ade286f097067342b0883f3a0c3310419116e4ed0f07da899138874d192" +
		"1bc1cf2e855a3f5982c10b4eaeff328c4e11a68619a74aeddf38da86e0c3b036d98a86a4" +
		"f22bf4917f19e4f94e6ee356dde6a84d1e81b067685792185bb11b34896ab5e4b78cdab2" +
		"9056b8aa811752e207fcfa85bee8142e796665f7bd6e43fff70282d53ffc0b1b7fda21c6" +
		"f8248a80a335a669d7d53cbe7e072fbaed7e6c762fdf85a80707ed4f994fa99a314d8e61" +
		"75f9ae64bbf591b8c8bb5aadbc31e17efc0871ede79a66f98ba4a1bc5596184a04172526" +
		"35373c3f5055747f96abb3cef0f4f7171b3a5a7e8091a7b1b2bec9dcf00f3c56637894a1" +
		"a6b2d7e5fa020f263a3b46565868696f748c93b2d2d9ddebeff100000000000000000000" +
		"0000000013212d42304502204b68a952f35e1e27f42a2e0f903b71d1a3c8ec6a5989a722" +
		"8da43782e9040fca022100fc3ec238f3403603ac678e620d3d28c68db62c403db694d23d" +
		"23a5e9a6bd9187"
	Vec1Pub = "ba71f9f64e11baeb58fa9c6fbb6e14e61f18643dab495b47539a9166ca0198131c44f826" +
		"bbd56e34e55db5e5e2d733485e39ea260fc6000c5ea4ba80d3455cde53b46f34482aedfd" +
		"5450fc2e1ba4f25d15f9c144242fb39bb52287189030c50498e1717b7c758b190a6748ea" +
		"9aa3f7acaaf2c7cb526ed717c9f79aeb84214fa5cd8ded92a0c3fa1558810f12c7050a36" +
		"7708d196cd24e5af974904aed8e4ce8872e8696b0b7bca50e452cd7d30ea9a4adac0311d" +
		"672c6bde8496240b07431463708895cd9bafc31632d7397649388fdafcbf7d305a3de9a4" +
		"95eca7433a8f83ba0f0b25c413c6e39c96eb7d691b34d37ce37f1eead1cf217e25ef34ee" +
		"cf3f7c60f84b8edfdde8405d4f832576c61ef98e0a2f28da187700953924f686b9461470" +
		"5bcf53d33fedd4348edddbdf28b5065e1f20775043e85cf931f829179363a1a7e7404a83" +
		"8ec00086b0976386fe637c98244757e3f769ddd4467471bfad670f9a05f8246ee50a7b1e" +
		"af87fc4069c3ae2aa2033258117792f0bcd49e083fd1bc7496abff29cc94e4868b21214e" +
		"d316525399a610fbdd4a80e7c80715f29578e2a84bb40bdddbd9f47a11b6e7da118a1b65" +
		"8d359e8aef55eb46b5376b5b655979984a922beebfc59bcd600d5309dccd72dbf0787db8" +
		"ba757b537c1eafd5c0f50ea4bc9583549e2829a42c28cac248c96d78124c47159b18aedd" +
		"754aba17b19d430fb78f633ea9d26f54a9bd50f8d8f6b73594f828976e7ea09c53bbb9f1" +
		"1a56c9507fb89b9a5ebc037a37267a95f85b8d64ca97192b10a66f417b3f61fe9ca57130" +
		"a48fd925eae2ab5502d571c8a51903c1d398f4c1f76a7e11743976afdbc697f23094a3cd" +
		"761ff9685de32e09fb3c28add453490300bc7c89dc01780096071722945775f264e1b062" +
		"3bcf4619c712c838761205d87691b75ef360196cbb9e9b92a0d4c4ed62326e5024d77510" +
		"b8ee2c7426cc22eae209dc9f13bde6bf08f5e7181bd3b459450b451a51539a715c21d67d" +
		"d330eb5970db00d9edbfb2822b036fa13bafeb86d8dc78866e3f8d43e53d78cca5595a6f" +
		"af886b5dc112f1cf4adcfa875800d90b48883af97316fe1506873fc157e570eacbfd2228" +
		"68d14234101966afb6bf9940829253a953ada89fc756b6a849f70acb9838e69faa50bba7" +
		"5e3e89c2adb57e86d088ab9b04a28e670709172243ec5e0008a5ceaf3f8722f487302596" +
		"ffd755ad1b82a49c34b3469515b46aa290cd86ee38ea7a9be3f103610335b531cca333dd" +
		"fe32b14510f4b07ef95fc6684e8c454a92c10dbb5d59c7a7c63fb305fe881967d99e669e" +
		"b632840582560bb403431d40f75a4954908482278292821f4ea91e42e78fa48caee3c836" +
		"146dcfd738d117e92e9a15137d28e8e6a4b4622650cb413504cb3a335d44beec5746c1c2" +
		"94b1e8cb99cb608d928f8ce3563632c521f23d13c61a8f61c01df8c96c7360db4f3c68aa" +
		"5d2fdd342a62ff3459c116389421ab43e8584c45882b50e6e4e96db6f0b8fde890d5dbfa" +
		"dcd88690b449e64240ddb2023747f308363e301aa77757169fc6150628d5920b5aa1ab1c" +
		"8cbf44cb00e025d7879d72b479e3af5311c785725590da9c89b9fc3b8450769554eb44d2" +
		"03eba2bbaef9cad2237011c2ea44eff00f299a48ffe28ca93ddf85f76608242ef8d6cc24" +
		"610a1e2078fcac4f9385c314905ecaa82e553916d94d1a7c1ec652aa08897083daa2ebb1" +
		"775fbc471ae27777d7904ea9f1b92bcac3d8a3158426087b645b1108f0d65fec93789c05" +
		"3743ca14fd63d05e98b652df2b9c2ff9ce05f1940703ffb273f80e0e2732eca9960d981b" +
		"4cfd3b7bb8045b3c3830546b9dd8db0d046b17d1f2e12c4247f8bce6e563a440f277037d" +
		"812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315e" +
		"cecbb6406837bf51f5"
	Vec1JWKPriv = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAwMQIBAQQgAAAAAAAAAAAAAAAAAAAA" +
		"AAAAAAAAAAAAAAAAAAAAAAGgCgYIKoZIzj0DAQc"
	Vec1JWKPub = "unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_G" +
		"AAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jq" +
		"mqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLo" +
		"aWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemk" +
		"leynQzqPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe" +
		"-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqD" +
		"jsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzU" +
		"ngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtl" +
		"jTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4o" +
		"KaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nx" +
		"GlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY" +
		"9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBi" +
		"O89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj1" +
		"5xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpv" +
		"r4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOt" +
		"qJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW" +
		"_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLB" +
		"DbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2" +
		"FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHy" +
		"PRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv6" +
		"3NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHH" +
		"hXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swk" +
		"YQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPY" +
		"oxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgb" +
		"TP07e7gEWzw4MFRrndjbDQRrF9Hy4SxCR_i85uVjpEDydwN9gS3rM6D0oTlF2JjClk_jQuL-" +
		"Gn-bjufrSnwPnhYrzjNXazFezsu2QGg3v1H1"
	Vec1Kid = "bJ8aA7ZIsHYNGb4GVaIxupyHLmFNuU1jThxqAXK0Sio"
	Vec1JWS = "eyJhbGciOiJNTC1EU0EtNDQtRVMyNTYiLCJraWQiOiJiSjhhQTdaSXNIWU5HYjRHVmFJeHVw" +
		"eUhMbUZOdVUxalRoeHFBWEswU2lvIn0.SXQncyBhIGRhbmdlcm91cyBidXNpbmVzcywgRnJv" +
		"ZG8sIGdvaW5nIG91dCB5b3VyIGRvb3Iu.n4lG9qkiRMktRpBwUO2U_G5mP7tk1Vf7nNX_0OX" +
		"398PDkz0wmqHgqLodXrVEmErocDkAtSusGOEK-MRIdP7mV_6vy4sjXf_U3cbyDiTu8f9j12j" +
		"PxjFD7tsx--Ld5jLiaCcE17uiacS_w0jQaOhA68nz9Et5U16QfDNLlP9k1pKLuwMFEMoJ8ye" +
		"NOIzvmu3A3aZtD63-8gVX3jNGngxoDcSxkrDdeIM1r6Nmvvbe_ZJaIhcYPAmyObtmF9UbSm1" +
		"SqL7lYBh7kOnK268DOj4cG950nKjbS84fRfymZf-yb1Slc24DOJj54PGe6KH5wdckUi-o2M3" +
		"WjmA9VywIkMOpKIziqPC0hHe6Rc2V6uQ9c5XgdBptTxDqk8R_u5lk51hdIHk2C5pd_VnZEIE" +
		"9kWym4MevcLcQkD6KLA-KkDmqoIOiLQA9wzy-C2EVTwXFKkWC7IBNKGBXHXNVA9XmNdcTNro" +
		"M7RRVve2MjM9M5uECQl8l6G5Rc9zsck9PuicRRc097_2L6fPQ_CoHZ-MK9iu0f0-5spAI60Z" +
		"ikKqp68pVixDFhQ8k59Mby7MTNfkEGLWzAE0XQJrpzJ8_f0IRtWCTyktvqwoPtf81OrKz-MQ" +
		"vV2ii-xviKmGqOBnqcAglK_l1OQGbwBa2e1ZlCqJpo2wwtaWzO80KOnKjssuHhidEyjwJArr" +
		"5a8QppITZvKyVrbIWydFhznpD-KeqPKQUM8NhlkqI02PE9TCTmBGa_lYkLbLc5GPUJ1WooDY" +
		"zG21_Okbg9kJDAnK6BqFeGIGEmsqVDBPO4zc9tNVm61HCycG9qTgjqN7z-8rzB6pqCJT0hyg" +
		"SfCPi6LmHswsiOt9gWPxTgtTQGvQWir-htv7LRMC7aM0QDhyJVfM4z3mpx1aJn7cfPgpV1Zx" +
		"3SEycfHaXYHrIsQjgKA6nFTgtBD-iA26967TUHKCL6RyJ_nV6Uw60eMRK1GX8YTtqst6WjGN" +
		"6m9imXQL3fHwER7hg-9m6yyWGojunqmlYe758kC4WrkfGjigR486-GFGwIeZ-NaZ39cqAn0t" +
		"RHySn_P6vtTLRTDwz6y_qARuEERKOIAQx340FDzRXlAqezRjW_7AUOlexOpJCzMDiimM3ChD" +
		"KKUvf3WHejoDCNKdkxwyawOlg__4Lyy_pS4e_mIhMmHL2ALslYYAcIWDk2cb_XLy8KsX9nLU" +
		"3Wa2swYwUJRsUlHaTBFtOL95xBVUJ-jMnO0oBKGTlCX1EZ6Hr90cGOJtGj0ngAbuZWJ89vCf" +
		"yu14o7XbyJMJnbwsRDyJcVTVRkHamSdARqd5O-S6dNzEICSYxmBCkypBxpM4Mrv_sE4ZWwhN" +
		"b8a8SOL5vr4MssTRJF_g8fwOj2rK_gLjUsh1Ui9qd9si5UIMaXkBvmijGMbu07cVPjsCfyV5" +
		"2uc5wiOCWPvKGiSnf9_jj0d7fY4m2P9S1C5sPc4PC2UueRHgv-H00ZJay3Pt7az1MY6B3uMM" +
		"FiUc78-k2pl4y1lVJNciEhwhQdm_dN2uU-WwNmfR_XhxiAk4zib_PIA6JhrzUb5zoSapcVUy" +
		"mMP4a8QUp3vb455rHvWV_V0wMY2-wni1rgscMTQsxrEEI3p_pAx1nojzuwc8ixkf7xBcGo3R" +
		"qrwxf6NwLa8ZTEl1KA2NMLUMUIN_yRAqBZ5OUKqu139qHTROOw48Eu6cBouWLAkkaVVECS7V" +
		"vnyS259OYMxc4Ut0HHRatE16BTIg6dFbKEiZE4kHtvm-bWNut6M7jRAF9NP-i50JBT5e9Rx0" +
		"wxU5OFfS9lEqMvwdzdrrUdyC9M3ZLgDxK46gFbauphmSnW5pUUzN3gSDIJntpwO52G6QB06J" +
		"JZQHwzwu2AFyLXlc4c3Be10eLVuV_oe02r5I9Zwc3SswMwPce3XTOzBq9P6TQYzSYc8LUQEy" +
		"NPaeNrvMshZYTrYuABUOWXuWGdXQ3AA-hu8VeeRmBg07qA7_PZJ1l3IFS3V1CMfAPtRIdn0Y" +
		"G-JmbtKATdKb_766CdX7ccs8uOyTQSZQGDDWJGMeiRpUOOLP2bntTww3b_3xhbn77cj957-D" +
		"h95Uv_Y74MOslxI4rrEnt1R4RHOU79GTPkeV7UVRx0_5_uDad8BkFselvogGuPHLa2GOBRhv" +
		"90OeXM6ePJ9wFBZQiLu9KEhvpR9ojGelrbhTCIAxalJ-eRmIvH6M5th5mSRvG8WkS5nGk0rl" +
		"wYwM6ery-ULL3im_iBYcu9gHf1V4DcoPZ97oDcyWpxd9n9daaL0uYsCZt29AZu1rmATwUKMt" +
		"Qlr2JBETA-XKA4zHg03m7LP4bqciXiv4rQW-vvbtVUVE4o9-6qQEHn-tyUhxeruOzsFnRhRu" +
		"0KzX77d1ywqnZ8FEwUkcr2mb6USXnYKwttkkGTpmJ-07etU35rw30hlUK8pAwh-3irDBvv7g" +
		"Bxt_P8Xw63NJimclQdhHMkaHOOU4ZtSsJ4A3x1cgLjR-0RhcdTpow8-pHSl5n81IgEwZc8kD" +
		"cVtKKmjONh5Sjc05MErnZkSHUlVc0KewUo53ZbVmX2YW0CfQwRca9dyz0zEuGa4WXIPma_QX" +
		"lpQrumFJsfpYBsyUsXzOs4ZThy-yv1UZQyHNPB_Jtk-2vKMyoyzxEczjXMBcb2mPGXX2UxNE" +
		"sTuTyO5EB9EMaZoReodXPQ33BXXZRwFlCsEmTt7BXglUgnGgx4IdTE-ZMnohGnh7IRrwdj1v" +
		"sU8z8Gf7pcucxuLgb6gCtNa9Ou93VipHkMtP2cbQaUlvDuekzTqa4Ha2ddDz4Ce-QlJw2sKZ" +
		"olnDKWeHnCOiLrXhKX4VXfaJyx5Lnz5_KKpZf4Aumf4cC_Dz2FW9OfuWLne62vllyet4obwl" +
		"wZzQrCIPzoMMxBBkRbk7Q8H2omROIdNGSG8HPLoVaP1mCwQtOrv8yjE4RpoYZp0rt3zjahuD" +
		"DsDbZioak8iv0kX8Z5PlObuNW3eaoTR6BsGdoV5IYW7EbNIlqteS3jNqykFa4qoEXUuIH_Pq" +
		"FvugULnlmZfe9bkP_9wKC1T_8Cxt_2iHG-CSKgKM1pmnX1Ty-fgcvuu1-bHYv34WoBwftT5l" +
		"PqZoxTY5hdfmuZLv1kbjIu1qtvDHhfvwIce3nmmb5i6ShvFWWGEoEFyUmNTc8P1BVdH-Wq7P" +
		"O8PT3Fxs6Wn6Akaexsr7J3PAPPFZjeJShprLX5foCDyY6O0ZWWGhpb3SMk7LS2d3r7_EAAAA" +
		"AAAAAAAAAAAAAABMhLUIwRQIgS2ipUvNeHif0Ki4PkDtx0aPI7GpZiacijaQ3gukED8oCIQD" +
		"8PsI480A2A6xnjmINPSjGjbYsQD22lNI9I6Xppr2Rhw"
)

// ---- Vec2 ----
const (
	Vec2Seed      = "0000000000000000000000000000000000000000000000000000000000000000"
	Vec2EDDSASEED = "0000000000000000000000000000000000000000000000000000000000000000"
	Vec2TBS       = "65794a68624763694f694a4e54433145553045744e445174525751794e5455784f534973" +
		"496d74705a434936496a56465648703065574642555774325a6d786f6257704b4e6d3130" +
		"5a486473563056694d3035794e486c7459305277546a686c574645346144516966512e53" +
		"58516e6379426849475268626d646c636d39316379426964584e70626d567a6379776752" +
		"6e4a765a473873494764766157356e4947393164434235623356794947527662334975"
	Vec2MPr = "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d50" +
		"5349472d4d4c44534134342d456432353531392d53484135313200d23794746d85892c08" +
		"6d70a49905c7e9e4012755204e01da3af1d4d17743a448ec42685a47c8913bde2cf7eb4d" +
		"eb3e41aee03802d6bb889ebf61177aff41cbab"
	Vec2Sig = "2f74ba78d8ce867b80c7648fd19a7cafa13c5f654d292d220ff219ffe9c3ef1a72656884" +
		"83cf892e6259b93c334f2a68aef51b7ac8ec392b8a7c39eab85b2fd2c0d8a0e99449d52d" +
		"cfea52dc5af09ddc9647f0cf65150e0ce8b1ab400f6dd138a193cd9f74b0ef928e476c31" +
		"17d3191e9675c647a826f5c9c69760bd60107f4ea952ea836cb1d11f53985d9d6acecd97" +
		"d10a0f974c252d4843c9b011511232702e74f62812a0c6977438a0f120741cee9b296807" +
		"d058f3e0c2919b9775f090308b604787942e455d5037657fb0d97e9491af4b8f71f1bfb9" +
		"0ca129b146b6ea051277bda2ed06c804a7252051f212d82f663a3ee0893745e85d6f9ad8" +
		"80dc6d47ab389d59a09b673f2da40a1cf590bc8dbd3408a3852e357636742c2b2527afa2" +
		"332bbeaefd1b21488bc98107f32fe1b82cb1ed4dc01d2929e1baa4fbac6c6908594a37a2" +
		"51a128f946f6d8ce31f2f09413e7be8774c788f18a87345d05b1ea288391d5b74d85c34b" +
		"6c92f8dae794109863a275610b893d6746bae6defcda7ad211e3c0bd50442b6e68b8a396" +
		"f6f087fe6653506109f3bd3c46fce5c59ffc662e5b853ade7040797275b1742353058413" +
		"90fccea02269ab8c6067f67641ae6b408043140ac7205bed8a3b2efb218211b0fa04f57c" +
		"4e1343aec9730de5720ec60300d7547c967a34f3ea9ffe635302a1ab3d4bd04b5d3f3f45" +
		"3033e4b559d0fd3c46b012e36b018d2f33fae3e82a0bc03d081b02b31f739c9d71fc6351" +
		"8e7445c0054ae19040dd4f85bc4fd23e2a97d0c8de15b0a9430007e0615e7f7a64ea03bb" +
		"e007d12bf8746455e61161b0bfa1482297c62f8c890b6f287105b474636b0b410095d506" +
		"36453a1de2afc70886e675f147002086bfd03be61fa0b1c340d4d1d453b30a4eb14e75b6" +
		"ea6baa14925e7f46379cb774f2e1dca1690d69a0e41963341475c9189095bcb232d3859b" +
		"511d6457f89de6b02bc7abb533c2fdfb2149128efb483368f1b6b8b7181fc5dfa4bd18de" +
		"e5adc75210092273afbdb51f311fa05bef34c2e4da64a8d8a916379760aad660056d359d" +
		"4494f09b4e20a5f47090a95d9ebbcec4fc1ff30debd804e8955119eef646730e81240960" +
		"0b4b37bd30d8f60517662e0ef1f2e9b5a7ca6ea13c6b839ae5add377e0349fb8792ca384" +
		"238e19a845c8f3312d00310da05562bc9bf11a7107a172ae97111a8101f94766786fbf68" +
		"1b80741c23294f718b1050b3b9596f8873979dc29c9677ed1c126e5db9bd4a7f1456096d" +
		"71d9fcfa261a605b81054b9bb42f03d2e2063eee3cff6053b4767153c03ea2f647c3a8ad" +
		"419a6df97fc033cb30baa387b07af87384e23217c35e303eb15a892e6949f3a2b00754e0" +
		"a280308d3c8c1570f490ab9a20ae7ba73dc6119f154b98c163fe06bd711b74633d24e301" +
		"6da3fbca0d6c20aa9bed7b0abf0c3dfc8206592fa2deb4d1e122a9b9730759e48362baaf" +
		"cb2e4e9ebd0b67b7b6a1c97e096ca3ee15e5d3058c2d4f25a389f93fbc22f26632e4c8ca" +
		"33f5b49aa895be1e2b562a5e2327d15da049c5fde124250f3010cf0541c3bd61e5d45897" +
		"8db0fe37eb2b3fb657c00ac37bc7a56e76b27dc1a5cbfcb822479621f0ffd9ae5059eace" +
		"1bb24d7e64f928ac375e34ffd9cdd87ba114387be818c8a3c868afb03ca8eeda7f67bdc6" +
		"e1f411a599a4909b43ad9a5b76717de2867fba07cc9e20cf3665d0757170dd49b765929b" +
		"46c01bbbeab7f7795bb290487d159cb181c07341c277cec423cba32c7f8f98c247ab837e" +
		"34e0a3ad50ed86abc58382a9defea9f646b2d320dba8e7c6a82ac747743af357777b988b" +
		"f498d77f62247dab94c44c9644a49189ad04d3e2a5159c6ef3f8d995bf26a3951f8e6a87" +
		"5451292daf1143009aeaa4cfcf95de5d2b34f12b32b9245b57c2a7ee8889ec36ecf2cb30" +
		"c635a82d5a525c91f7187fdbc917b6f3e9c9a4a7df0c41273ffa87da1af4c19d3cb04160" +
		"d57bfa1414179c47cfd19bf81e59e431815b3e1d6f42e27b05dfc83027e7d470dd50d8fc" +
		"08ba41035d11e1f9da42f341e32d19018b8885d75b5c63f668477fdfc2ebb10108f8c7d0" +
		"ec261aeb0647196d2905c598753ec25914defa7625e6221a594635a1974d6b95bec6f753" +
		"9458e89d428ba6f6344f38158923f76ac1c7d37e32e23ae0d020b1449f8e3257ae98ead8" +
		"a47095fe2d2076f42d8d7f0f5abd83f570a15664bafed063c14e597e88afc3ea7386d5a8" +
		"59af15b48ac9c5dde04cd8cfcdd6cc8fd3e9da6275d71cf41c13533a7a281de3d20f371c" +
		"2d4dd5855f66bd0bfe367339b6e29044ae0361ab77a7d61a954bdc0db910fd7432802f69" +
		"5143eaf50ab6e142e2c0d813e14fd67b060e5184fea10cc927945157a0c52bc7232311d9" +
		"d325c42a03c7c60d7844674cf66880b51b864527600a531359d3d623654827953823469e" +
		"37179fc889f60f69c8d7fff4b19b3751909cd92211f89aebb256464c81ab45fbac92f4ec" +
		"7d2454fa9ae888e1c439401fd2f9dea24ebb7b7cd74dd7e29b0eef05e7873d0e1a2a6c01" +
		"f2ce7bfd9eb2567b0fd666c4cc1be2c48108053d946622abfa72e2598475cde32a5e6f10" +
		"4ae4ff3d7ef2e6c71eed0403d66f5c04265b0e1d8611e8dedcd899dbe671fe06e7ff3027" +
		"3eb605f860c6871c877779e50e4eb708fa3986c282fa0042dadfdf4131e41261eed84aad" +
		"52517f777f8dfdeaa822195fd37a4a4c4971d2b33cb7abea2e841021b2aed17af5b9dd82" +
		"aa10aa6479a475d71cbb196954b8745e4b2335f8d3d6c86e6a7e4d9bdcc480c81a120386" +
		"1194efb2246db3c34b7c6d24d3b18edf254b66026455df8b842930d1bf50d779c0714be1" +
		"fe701868efb5f9e6f6bbe6776ed3f312e3012a67318279d780f639a38611a3e0efa720f5" +
		"bc204ec2eabb68cf6908cadc71abfee1d5cf2dbabe9e595383549e6fb27e4eef9412d5d8" +
		"563020f309021e53baf5a9af1fa114fef620520b8cc20b6f48aa8badc9513a7c97d47f72" +
		"5174adadc25b8151ce4865cd22a77cd773ebeada29cadef443935089d65e36d94cc66181" +
		"38a93ecf3c5c23cad1cbdafdee465f011aaf4706b9b56723f90113aa532cf6feeaba7553" +
		"e766de31b87051cf5eff60d8b22fe979ca80ede748e69c7ed6811d086e1a700afcccdae6" +
		"175b25e5695ffb7aaacab26d6496b2dce841d7c25f3e6f0715db8b88c21b79a42e6647a4" +
		"0ba8cfddf2ad0331afa14aee9458891f746ca3629a74f01ae3f3b2abd760a53ebcc69746" +
		"c6df4320e87d35555e71309e29581d5284c3e089618018bd5f7a3e8f0566dc6d1e255e7c" +
		"9699b1cadfec010a23373a3c3d535557668a8cb8c0d1dbe7181b1e212736526f748c9192" +
		"a4a6c6d3dfe6e7ff030f101f30344c5d74848a8fadd1d2e7eaedfb000000000000000000" +
		"000000000a1c3043d627ecbcf614d1d4ae93845f32ff7dc188241509b154df2cb12e41c3" +
		"ab5d043eeed0919381103816b84c6cae3c1db31464ad484cca61b7aaceae0a252322d50f"
	Vec2Pub = "ba71f9f64e11baeb58fa9c6fbb6e14e61f18643dab495b47539a9166ca0198131c44f826" +
		"bbd56e34e55db5e5e2d733485e39ea260fc6000c5ea4ba80d3455cde53b46f34482aedfd" +
		"5450fc2e1ba4f25d15f9c144242fb39bb52287189030c50498e1717b7c758b190a6748ea" +
		"9aa3f7acaaf2c7cb526ed717c9f79aeb84214fa5cd8ded92a0c3fa1558810f12c7050a36" +
		"7708d196cd24e5af974904aed8e4ce8872e8696b0b7bca50e452cd7d30ea9a4adac0311d" +
		"672c6bde8496240b07431463708895cd9bafc31632d7397649388fdafcbf7d305a3de9a4" +
		"95eca7433a8f83ba0f0b25c413c6e39c96eb7d691b34d37ce37f1eead1cf217e25ef34ee" +
		"cf3f7c60f84b8edfdde8405d4f832576c61ef98e0a2f28da187700953924f686b9461470" +
		"5bcf53d33fedd4348edddbdf28b5065e1f20775043e85cf931f829179363a1a7e7404a83" +
		"8ec00086b0976386fe637c98244757e3f769ddd4467471bfad670f9a05f8246ee50a7b1e" +
		"af87fc4069c3ae2aa2033258117792f0bcd49e083fd1bc7496abff29cc94e4868b21214e" +
		"d316525399a610fbdd4a80e7c80715f29578e2a84bb40bdddbd9f47a11b6e7da118a1b65" +
		"8d359e8aef55eb46b5376b5b655979984a922beebfc59bcd600d5309dccd72dbf0787db8" +
		"ba757b537c1eafd5c0f50ea4bc9583549e2829a42c28cac248c96d78124c47159b18aedd" +
		"754aba17b19d430fb78f633ea9d26f54a9bd50f8d8f6b73594f828976e7ea09c53bbb9f1" +
		"1a56c9507fb89b9a5ebc037a37267a95f85b8d64ca97192b10a66f417b3f61fe9ca57130" +
		"a48fd925eae2ab5502d571c8a51903c1d398f4c1f76a7e11743976afdbc697f23094a3cd" +
		"761ff9685de32e09fb3c28add453490300bc7c89dc01780096071722945775f264e1b062" +
		"3bcf4619c712c838761205d87691b75ef360196cbb9e9b92a0d4c4ed62326e5024d77510" +
		"b8ee2c7426cc22eae209dc9f13bde6bf08f5e7181bd3b459450b451a51539a715c21d67d" +
		"d330eb5970db00d9edbfb2822b036fa13bafeb86d8dc78866e3f8d43e53d78cca5595a6f" +
		"af886b5dc112f1cf4adcfa875800d90b48883af97316fe1506873fc157e570eacbfd2228" +
		"68d14234101966afb6bf9940829253a953ada89fc756b6a849f70acb9838e69faa50bba7" +
		"5e3e89c2adb57e86d088ab9b04a28e670709172243ec5e0008a5ceaf3f8722f487302596" +
		"ffd755ad1b82a49c34b3469515b46aa290cd86ee38ea7a9be3f103610335b531cca333dd" +
		"fe32b14510f4b07ef95fc6684e8c454a92c10dbb5d59c7a7c63fb305fe881967d99e669e" +
		"b632840582560bb403431d40f75a4954908482278292821f4ea91e42e78fa48caee3c836" +
		"146dcfd738d117e92e9a15137d28e8e6a4b4622650cb413504cb3a335d44beec5746c1c2" +
		"94b1e8cb99cb608d928f8ce3563632c521f23d13c61a8f61c01df8c96c7360db4f3c68aa" +
		"5d2fdd342a62ff3459c116389421ab43e8584c45882b50e6e4e96db6f0b8fde890d5dbfa" +
		"dcd88690b449e64240ddb2023747f308363e301aa77757169fc6150628d5920b5aa1ab1c" +
		"8cbf44cb00e025d7879d72b479e3af5311c785725590da9c89b9fc3b8450769554eb44d2" +
		"03eba2bbaef9cad2237011c2ea44eff00f299a48ffe28ca93ddf85f76608242ef8d6cc24" +
		"610a1e2078fcac4f9385c314905ecaa82e553916d94d1a7c1ec652aa08897083daa2ebb1" +
		"775fbc471ae27777d7904ea9f1b92bcac3d8a3158426087b645b1108f0d65fec93789c05" +
		"3743ca14fd63d05e98b652df2b9c2ff9ce05f1940703ffb273f80e0e2732eca9960d981b" +
		"4cfd3b7bb8045b3c3830546b9dd8db0d3b6a27bcceb6a42d62a3a8d02a6f0d7365321577" +
		"1de243a63ac048a18b59da29"
	Vec2JWKPriv = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
		"AAAAAAAAAAAAAA"
	Vec2JWKPub = "unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_G" +
		"AAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jq" +
		"mqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLo" +
		"aWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemk" +
		"leynQzqPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe" +
		"-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqD" +
		"jsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzU" +
		"ngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtl" +
		"jTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4o" +
		"KaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nx" +
		"GlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY" +
		"9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBi" +
		"O89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj1" +
		"5xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpv" +
		"r4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOt" +
		"qJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW" +
		"_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLB" +
		"DbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2" +
		"FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHy" +
		"PRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv6" +
		"3NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHH" +
		"hXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swk" +
		"YQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPY" +
		"oxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgb" +
		"TP07e7gEWzw4MFRrndjbDTtqJ7zOtqQtYqOo0CpvDXNlMhV3HeJDpjrASKGLWdop"
	Vec2Kid = "5ETztyaAQkvflhmjJ6mtdwlWEb3Nr4ymcDpN8eXQ8h4"
	Vec2JWS = "eyJhbGciOiJNTC1EU0EtNDQtRWQyNTUxOSIsImtpZCI6IjVFVHp0eWFBUWt2ZmxobWpKNm10" +
		"ZHdsV0ViM05yNHltY0RwTjhlWFE4aDQifQ.SXQncyBhIGRhbmdlcm91cyBidXNpbmVzcywgR" +
		"nJvZG8sIGdvaW5nIG91dCB5b3VyIGRvb3Iu.L3S6eNjOhnuAx2SP0Zp8r6E8X2VNKS0iD_IZ" +
		"_-nD7xpyZWiEg8-JLmJZuTwzTyporvUbesjsOSuKfDnquFsv0sDYoOmUSdUtz-pS3FrwndyW" +
		"R_DPZRUODOixq0APbdE4oZPNn3Sw75KOR2wxF9MZHpZ1xkeoJvXJxpdgvWAQf06pUuqDbLHR" +
		"H1OYXZ1qzs2X0QoPl0wlLUhDybARURIycC509igSoMaXdDig8SB0HO6bKWgH0Fjz4MKRm5d1" +
		"8JAwi2BHh5QuRV1QN2V_sNl-lJGvS49x8b-5DKEpsUa26gUSd72i7QbIBKclIFHyEtgvZjo-" +
		"4Ik3Rehdb5rYgNxtR6s4nVmgm2c_LaQKHPWQvI29NAijhS41djZ0LCslJ6-iMyu-rv0bIUiL" +
		"yYEH8y_huCyx7U3AHSkp4bqk-6xsaQhZSjeiUaEo-Ub22M4x8vCUE-e-h3THiPGKhzRdBbHq" +
		"KIOR1bdNhcNLbJL42ueUEJhjonVhC4k9Z0a65t782nrSEePAvVBEK25ouKOW9vCH_mZTUGEJ" +
		"8708RvzlxZ_8Zi5bhTrecEB5cnWxdCNTBYQTkPzOoCJpq4xgZ_Z2Qa5rQIBDFArHIFvtijsu" +
		"-yGCEbD6BPV8ThNDrslzDeVyDsYDANdUfJZ6NPPqn_5jUwKhqz1L0EtdPz9FMDPktVnQ_TxG" +
		"sBLjawGNLzP64-gqC8A9CBsCsx9znJ1x_GNRjnRFwAVK4ZBA3U-FvE_SPiqX0MjeFbCpQwAH" +
		"4GFef3pk6gO74AfRK_h0ZFXmEWGwv6FIIpfGL4yJC28ocQW0dGNrC0EAldUGNkU6HeKvxwiG" +
		"5nXxRwAghr_QO-YfoLHDQNTR1FOzCk6xTnW26muqFJJef0Y3nLd08uHcoWkNaaDkGWM0FHXJ" +
		"GJCVvLIy04WbUR1kV_id5rArx6u1M8L9-yFJEo77SDNo8ba4txgfxd-kvRje5a3HUhAJInOv" +
		"vbUfMR-gW-80wuTaZKjYqRY3l2Cq1mAFbTWdRJTwm04gpfRwkKldnrvOxPwf8w3r2ATolVEZ" +
		"7vZGcw6BJAlgC0s3vTDY9gUXZi4O8fLptafKbqE8a4Oa5a3Td-A0n7h5LKOEI44ZqEXI8zEt" +
		"ADENoFVivJvxGnEHoXKulxEagQH5R2Z4b79oG4B0HCMpT3GLEFCzuVlviHOXncKclnftHBJu" +
		"Xbm9Sn8UVgltcdn8-iYaYFuBBUubtC8D0uIGPu48_2BTtHZxU8A-ovZHw6itQZpt-X_AM8sw" +
		"uqOHsHr4c4TiMhfDXjA-sVqJLmlJ86KwB1TgooAwjTyMFXD0kKuaIK57pz3GEZ8VS5jBY_4G" +
		"vXEbdGM9JOMBbaP7yg1sIKqb7XsKvww9_IIGWS-i3rTR4SKpuXMHWeSDYrqvyy5Onr0LZ7e2" +
		"ocl-CWyj7hXl0wWMLU8lo4n5P7wi8mYy5MjKM_W0mqiVvh4rVipeIyfRXaBJxf3hJCUPMBDP" +
		"BUHDvWHl1FiXjbD-N-srP7ZXwArDe8elbnayfcGly_y4IkeWIfD_2a5QWerOG7JNfmT5KKw3" +
		"XjT_2c3Ye6EUOHvoGMijyGivsDyo7tp_Z73G4fQRpZmkkJtDrZpbdnF94oZ_ugfMniDPNmXQ" +
		"dXFw3Um3ZZKbRsAbu-q393lbspBIfRWcsYHAc0HCd87EI8ujLH-PmMJHq4N-NOCjrVDthqvF" +
		"g4Kp3v6p9kay0yDbqOfGqCrHR3Q681d3e5iL9JjXf2IkfauUxEyWRKSRia0E0-KlFZxu8_jZ" +
		"lb8mo5UfjmqHVFEpLa8RQwCa6qTPz5XeXSs08SsyuSRbV8Kn7oiJ7Dbs8sswxjWoLVpSXJH3" +
		"GH_byRe28-nJpKffDEEnP_qH2hr0wZ08sEFg1Xv6FBQXnEfP0Zv4HlnkMYFbPh1vQuJ7Bd_I" +
		"MCfn1HDdUNj8CLpBA10R4fnaQvNB4y0ZAYuIhddbXGP2aEd_38LrsQEI-MfQ7CYa6wZHGW0p" +
		"BcWYdT7CWRTe-nYl5iIaWUY1oZdNa5W-xvdTlFjonUKLpvY0TzgViSP3asHH034y4jrg0CCx" +
		"RJ-OMleumOrYpHCV_i0gdvQtjX8PWr2D9XChVmS6_tBjwU5Zfoivw-pzhtWoWa8VtIrJxd3g" +
		"TNjPzdbMj9Pp2mJ11xz0HBNTOnooHePSDzccLU3VhV9mvQv-NnM5tuKQRK4DYat3p9YalUvc" +
		"DbkQ_XQygC9pUUPq9Qq24ULiwNgT4U_WewYOUYT-oQzJJ5RRV6DFK8cjIxHZ0yXEKgPHxg14" +
		"RGdM9miAtRuGRSdgClMTWdPWI2VIJ5U4I0aeNxefyIn2D2nI1__0sZs3UZCc2SIR-JrrslZG" +
		"TIGrRfuskvTsfSRU-proiOHEOUAf0vneok67e3zXTdfimw7vBeeHPQ4aKmwB8s57_Z6yVnsP" +
		"1mbEzBvixIEIBT2UZiKr-nLiWYR1zeMqXm8QSuT_PX7y5sce7QQD1m9cBCZbDh2GEeje3NiZ" +
		"2-Zx_gbn_zAnPrYF-GDGhxyHd3nlDk63CPo5hsKC-gBC2t_fQTHkEmHu2EqtUlF_d3-N_eqo" +
		"Ihlf03pKTElx0rM8t6vqLoQQIbKu0Xr1ud2CqhCqZHmkddccuxlpVLh0XksjNfjT1shuan5N" +
		"m9zEgMgaEgOGEZTvsiRts8NLfG0k07GO3yVLZgJkVd-LhCkw0b9Q13nAcUvh_nAYaO-1-eb2" +
		"u-Z3btPzEuMBKmcxgnnXgPY5o4YRo-DvpyD1vCBOwuq7aM9pCMrccav-4dXPLbq-nllTg1Se" +
		"b7J-Tu-UEtXYVjAg8wkCHlO69amvH6EU_vYgUguMwgtvSKqLrclROnyX1H9yUXStrcJbgVHO" +
		"SGXNIqd813Pr6topyt70Q5NQidZeNtlMxmGBOKk-zzxcI8rRy9r97kZfARqvRwa5tWcj-QET" +
		"qlMs9v7qunVT52beMbhwUc9e_2DYsi_pecqA7edI5px-1oEdCG4acAr8zNrmF1sl5Wlf-3qq" +
		"yrJtZJay3OhB18JfPm8HFduLiMIbeaQuZkekC6jP3fKtAzGvoUrulFiJH3Rso2KadPAa4_Oy" +
		"q9dgpT68xpdGxt9DIOh9NVVecTCeKVgdUoTD4IlhgBi9X3o-jwVm3G0eJV58lpmxyt_sAQoj" +
		"Nzo8PVNVV2aKjLjA0dvnGBseISc2Um90jJGSpKbG09_m5_8DDxAfMDRMXXSEio-t0dLn6u37" +
		"AAAAAAAAAAAAAAAAAAocMEPWJ-y89hTR1K6ThF8y_33BiCQVCbFU3yyxLkHDq10EPu7QkZOB" +
		"EDgWuExsrjwdsxRkrUhMymG3qs6uCiUjItUP"
)

// -----------------------------------------------------------------------------
// Registry
// -----------------------------------------------------------------------------

func TestLookupRegistry(t *testing.T) {
	cases := []struct {
		name    string
		cose    int
		label   string
		preHash crypto.Hash
		trad    string
	}{
		{MLDSA44ES256, -54, "COMPSIG-MLDSA44-ECDSA-P256-SHA256", crypto.SHA256, "ECDSA-P256"},
		{MLDSA65ES256, -55, "COMPSIG-MLDSA65-ECDSA-P256-SHA512", crypto.SHA512, "ECDSA-P256"},
		{MLDSA65ES384, -56, "COMPSIG-MLDSA65-ECDSA-P384-SHA512", crypto.SHA512, "ECDSA-P384"},
		{MLDSA87ES384, -57, "COMPSIG-MLDSA87-ECDSA-P384-SHA512", crypto.SHA512, "ECDSA-P384"},
		{MLDSA44Ed25519, -58, "COMPSIG-MLDSA44-Ed25519-SHA512", crypto.SHA512, "Ed25519"},
	}
	for _, tc := range cases {
		a, ok := Lookup(tc.name)
		if !ok {
			t.Fatalf("Lookup(%q) not found", tc.name)
		}
		if a.Cose != tc.cose {
			t.Errorf("%s: Cose = %d, want %d", tc.name, a.Cose, tc.cose)
		}
		if a.Label != tc.label {
			t.Errorf("%s: Label = %q, want %q", tc.name, a.Label, tc.label)
		}
		if a.PreHash != tc.preHash {
			t.Errorf("%s: PreHash = %v, want %v", tc.name, a.PreHash, tc.preHash)
		}
		if a.Trad != tc.trad {
			t.Errorf("%s: Trad = %q, want %q", tc.name, a.Trad, tc.trad)
		}
		byCose, ok := LookupCose(tc.cose)
		if !ok {
			t.Fatalf("LookupCose(%d) not found", tc.cose)
		}
		if byCose.Name != tc.name {
			t.Errorf("LookupCose(%d) = %q, want %q", tc.cose, byCose.Name, tc.name)
		}
	}
	if _, ok := Lookup("ML-DSA-44"); ok {
		t.Error("pure ML-DSA-44 must not be a composite algorithm")
	}
	if _, ok := LookupCose(-48); ok {
		t.Error("pure ML-DSA COSE value must not be a composite algorithm")
	}
	if _, ok := Lookup("nope"); ok {
		t.Error("Lookup accepted an unknown name")
	}
}

// -----------------------------------------------------------------------------
// Sign / verify round-trip
// -----------------------------------------------------------------------------

func TestRoundTripAllAlgorithms(t *testing.T) {
	names := []string{MLDSA44ES256, MLDSA65ES256, MLDSA65ES384, MLDSA87ES384, MLDSA44Ed25519}
	msg := []byte("the quick brown fox jumps over the lazy dog")
	for _, name := range names {
		k, err := GenerateKey(name)
		if err != nil {
			t.Fatalf("%s: GenerateKey: %v", name, err)
		}
		if k.Algorithm().Name != name {
			t.Errorf("%s: Algorithm().Name = %q", name, k.Algorithm().Name)
		}
		sig, err := k.Sign(msg)
		if err != nil {
			t.Fatalf("%s: Sign: %v", name, err)
		}
		pub, err := k.PublicKey()
		if err != nil {
			t.Fatalf("%s: PublicKey: %v", name, err)
		}
		if err := Verify(name, pub, msg, sig); err != nil {
			t.Errorf("%s: Verify failed: %v", name, err)
		}
		// Full key verifies too (private material is ignored by Verify).
		if err := Verify(name, k, msg, sig); err != nil {
			t.Errorf("%s: Verify with full key failed: %v", name, err)
		}
		// Tampered message fails.
		bad := append([]byte(nil), msg...)
		bad[0] ^= 0x01
		if err := Verify(name, pub, bad, sig); err == nil {
			t.Errorf("%s: Verify accepted a tampered message", name)
		}
		// Public-only key cannot sign.
		if _, err := pub.Sign(msg); err == nil {
			t.Errorf("%s: public-only key signed", name)
		}
		// Verify with a mismatched algorithm name fails closed.
		other := MLDSA87ES384
		if name == MLDSA87ES384 {
			other = MLDSA44ES256
		}
		if err := Verify(other, pub, msg, sig); err == nil {
			t.Errorf("%s: Verify accepted algorithm name %q", name, other)
		}
	}
}

// -----------------------------------------------------------------------------
// Draft Appendix A.1 vectors
// -----------------------------------------------------------------------------

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex constant: %v", err)
	}
	return b
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("bad base64 constant: %v", err)
	}
	return b
}

func mustAlgorithm(t *testing.T, name string) *Algorithm {
	t.Helper()
	a, ok := Lookup(name)
	if !ok {
		t.Fatalf("algorithm %q not registered", name)
	}
	return &a
}

// TestDraftVectorFigure1 reproduces the draft Appendix A.1 Figure 1 vector
// (ML-DSA-44-ES256): message representative and composite public key are
// pure functions of the vector key material and must match byte-for-byte;
// the vector composite signature must verify. The ECDSA component of the
// vector was produced with a randomized nonce and is not reproducible, so
// it is verified rather than re-signed.
func TestDraftVectorFigure1(t *testing.T) {
	alg := mustAlgorithm(t, MLDSA44ES256)
	tbs := mustHex(t, Vec1TBS)

	mprime := messageRepresentative(alg, tbs)
	if !bytes.Equal(mprime, mustHex(t, Vec1MPr)) {
		t.Errorf("message representative mismatch:\n got %x\nwant %x", mprime, mustHex(t, Vec1MPr))
	}

	k, err := DeserializePrivateKey(MLDSA44ES256, mustB64(t, Vec1JWKPriv))
	if err != nil {
		t.Fatalf("DeserializePrivateKey: %v", err)
	}
	pub, err := SerializePublicKey(k)
	if err != nil {
		t.Fatalf("SerializePublicKey: %v", err)
	}
	if !bytes.Equal(pub, mustHex(t, Vec1Pub)) {
		t.Error("composite public key mismatch")
	}

	if err := Verify(MLDSA44ES256, k, tbs, mustHex(t, Vec1Sig)); err != nil {
		t.Errorf("vector signature verification failed: %v", err)
	}
}

// TestDraftVectorFigure2 reproduces the draft Appendix A.1 Figure 2 vector
// (ML-DSA-44-Ed25519) end to end: both components are deterministic, so the
// composite signature is re-produced byte-for-byte by Sign.
func TestDraftVectorFigure2(t *testing.T) {
	alg := mustAlgorithm(t, MLDSA44Ed25519)
	tbs := mustHex(t, Vec2TBS)

	mprime := messageRepresentative(alg, tbs)
	if !bytes.Equal(mprime, mustHex(t, Vec2MPr)) {
		t.Errorf("message representative mismatch:\n got %x\nwant %x", mprime, mustHex(t, Vec2MPr))
	}

	k, err := DeserializePrivateKey(MLDSA44Ed25519, mustB64(t, Vec2JWKPriv))
	if err != nil {
		t.Fatalf("DeserializePrivateKey: %v", err)
	}
	pub, err := SerializePublicKey(k)
	if err != nil {
		t.Fatalf("SerializePublicKey: %v", err)
	}
	if !bytes.Equal(pub, mustHex(t, Vec2Pub)) {
		t.Error("composite public key mismatch")
	}

	sig, err := k.Sign(tbs)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !bytes.Equal(sig, mustHex(t, Vec2Sig)) {
		t.Error("composite signature mismatch")
	}

	if err := Verify(MLDSA44Ed25519, k, tbs, mustHex(t, Vec2Sig)); err != nil {
		t.Errorf("vector signature verification failed: %v", err)
	}
}

// TestVerifyRejectsTamperedComponents flips one byte of each component of a
// valid composite signature: both must be rejected.
func TestVerifyRejectsTamperedComponents(t *testing.T) {
	k, err := GenerateKey(MLDSA44ES256)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	msg := []byte("tamper test")
	sig, err := k.Sign(msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	mldsaLen := mustAlgorithm(t, MLDSA44ES256).Mldsa.SignatureSize()

	flip := func(i int) []byte {
		bad := append([]byte(nil), sig...)
		bad[i] ^= 0x01
		return bad
	}
	if err := Verify(MLDSA44ES256, k, msg, flip(0)); err == nil {
		t.Error("accepted a signature with a flipped ML-DSA component byte")
	}
	if err := Verify(MLDSA44ES256, k, msg, flip(mldsaLen)); err == nil {
		t.Error("accepted a signature with a flipped traditional component byte")
	}
	if err := Verify(MLDSA44ES256, k, msg, flip(len(sig)-1)); err == nil {
		t.Error("accepted a signature with a flipped last byte")
	}
}

// TestVerifyRejectsSingleComponent rejects signatures carrying only one of
// the two components: the composite verifier requires both.
func TestVerifyRejectsSingleComponent(t *testing.T) {
	k, err := GenerateKey(MLDSA44Ed25519)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	msg := []byte("single component test")
	sig, err := k.Sign(msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	mldsaLen := mustAlgorithm(t, MLDSA44Ed25519).Mldsa.SignatureSize()

	// ML-DSA-only: the traditional component is missing.
	if err := Verify(MLDSA44Ed25519, k, msg, sig[:mldsaLen]); err == nil {
		t.Error("accepted an ML-DSA-only signature")
	}
	// Traditional-only: too short to even split at the ML-DSA size.
	tradOnly := sig[mldsaLen:]
	if err := Verify(MLDSA44Ed25519, k, msg, tradOnly); err == nil {
		t.Error("accepted a traditional-only signature")
	}
}

// TestVerifyRejectsWrongAlgorithm proves the label binds the signature: a
// signature produced under one composite algorithm is not accepted by a
// verifier of another, even when the key material is presented directly.
func TestVerifyRejectsWrongAlgorithm(t *testing.T) {
	k, err := GenerateKey(MLDSA65ES256)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	msg := []byte("label binding test")
	sig, err := k.Sign(msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	// Same ECDSA P-256 component, different ML-DSA set / label / pre-hash.
	other := mustAlgorithm(t, MLDSA65ES384)
	if err := verifyWith(other, k, msg, sig); err == nil {
		t.Error("accepted a signature under a different composite algorithm")
	}
	// The message representative itself differs per algorithm.
	m1 := messageRepresentative(mustAlgorithm(t, MLDSA65ES256), msg)
	m2 := messageRepresentative(mustAlgorithm(t, MLDSA87ES384), msg)
	if bytes.Equal(m1, m2) {
		t.Error("message representatives are identical across algorithms")
	}
}

// TestVerifyRejectsTruncatedExtended rejects composite signatures that are
// truncated below the ML-DSA component size or extended past the traditional
// component.
func TestVerifyRejectsTruncatedExtended(t *testing.T) {
	k, err := GenerateKey(MLDSA44ES256)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	msg := []byte("length test")
	sig, err := k.Sign(msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	mldsaLen := mustAlgorithm(t, MLDSA44ES256).Mldsa.SignatureSize()

	if err := Verify(MLDSA44ES256, k, msg, sig[:mldsaLen-1]); err == nil {
		t.Error("accepted a truncated signature")
	}
	extended := append(append([]byte(nil), sig...), 0x30)
	if err := Verify(MLDSA44ES256, k, msg, extended); err == nil {
		t.Error("accepted an extended signature")
	}
}

// -----------------------------------------------------------------------------
// Strict component parsing
// -----------------------------------------------------------------------------

// TestStrictEcdsaSigValue checks the manual Ecdsa-Sig-Value parser against
// the canonical form and the non-canonical forms the draft forbids.
func TestStrictEcdsaSigValue(t *testing.T) {
	// Canonical: SEQUENCE(0x45) { r = 32 bytes < 0x80, s = 33 bytes with
	// 0x00 prepend (first byte >= 0x80) } — the Figure 1 vector's ECDSA
	// component.
	canonical := mustHex(t, "304502204b68a952f35e1e27f42a2e0f903b71d1a3c8ec6a5989a7228da43782e9040fca022100fc3ec238f3403603ac678e620d3d28c68db62c403db694d23d23a5e9a6bd9187")
	r, s, err := parseEcdsaSignature(canonical)
	if err != nil {
		t.Fatalf("canonical parse rejected: %v", err)
	}
	if r.Sign() <= 0 || s.Sign() <= 0 {
		t.Errorf("parsed r/s not positive: %v %v", r, s)
	}

	cases := []struct {
		name string
		data []byte
	}{
		{"long-form sequence length", mustHex(t, "30814502204b68a952f35e1e27f42a2e0f903b71d1a3c8ec6a5989a7228da43782e9040fca022100fc3ec238f3403603ac678e620d3d28c68db62c403db694d23d23a5e9a6bd9187")},
		{"truncated sequence", mustHex(t, "304602204b68a952f35e1e27f42a2e0f903b71d1a3c8ec6a5989a7228da43782e9040fca022100fc3ec238f3403603ac678e620d3d28c68db62c403db694d23d23a5e9a6bd91")},
		{"trailing data", append(append([]byte(nil), canonical...), 0x00)},
		{"missing 0x00 prepend", mustHex(t, "30440220fc3ec238f3403603ac678e620d3d28c68db62c403db694d23d23a5e9a6bd91874b02204b68a952f35e1e27f42a2e0f903b71d1a3c8ec6a5989a7228da43782e9040fca")},
		{"redundant leading zero", mustHex(t, "3047022100004b68a952f35e1e27f42a2e0f903b71d1a3c8ec6a5989a7228da43782e9040fca022100fc3ec238f3403603ac678e620d3d28c68db62c403db694d23d23a5e9a6bd9187")},
		{"zero-length integer", mustHex(t, "3006020100020101")},
		{"empty", nil},
		{"wrong tag", mustHex(t, "314502204b68a952f35e1e27f42a2e0f903b71d1a3c8ec6a5989a7228da43782e9040fca022100fc3ec238f3403603ac678e620d3d28c68db62c403db694d23d23a5e9a6bd9187")},
	}
	for _, tc := range cases {
		if _, _, err := parseEcdsaSignature(tc.data); err == nil {
			t.Errorf("%s: accepted non-canonical Ecdsa-Sig-Value", tc.name)
		}
	}
}

// TestStrictECPrivateKey checks the ECPrivateKey parser against the fixed
// Table 3 forms and rejects everything else, including a present publicKey
// field.
func TestStrictECPrivateKey(t *testing.T) {
	// The Figure 1 vector's ECDSA private key component (P-256, d = 1).
	p256 := mustHex(t, "303102010104200000000000000000000000000000000000000000000000000000000000000001a00a06082a8648ce3d030107")
	key, err := parseECPrivateKey(p256)
	if err != nil {
		t.Fatalf("P-256 parse rejected: %v", err)
	}
	dBytes, err := key.Bytes()
	if err != nil {
		t.Fatalf("key.Bytes: %v", err)
	}
	want := make([]byte, 32)
	want[31] = 1
	if !bytes.Equal(dBytes, want) {
		t.Errorf("P-256 d = %x, want 1", dBytes)
	}

	// Valid P-384 form: prefix || d(48) || suffix.
	d384 := make([]byte, 48)
	d384[47] = 2
	p384 := append(append([]byte{0x30, 0x3E, 0x02, 0x01, 0x01, 0x04, 0x30}, d384...),
		0xA0, 0x07, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22)
	if _, err := parseECPrivateKey(p384); err != nil {
		t.Fatalf("P-384 parse rejected: %v", err)
	}

	cases := []struct {
		name string
		data []byte
	}{
		{"wrong length", p256[:50]},
		{"extended length (publicKey field present)", append(append([]byte(nil), p256...), 0xA1, 0x03, 0x01, 0x01)},
		{"wrong bytes before d", append([]byte{0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x21}, p256[7:]...)},
		{"wrong bytes after d", append(append([]byte(nil), p256[:39]...), 0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x08)},
		{"empty", nil},
	}
	for _, tc := range cases {
		if _, err := parseECPrivateKey(tc.data); err == nil {
			t.Errorf("%s: accepted malformed ECPrivateKey", tc.name)
		}
	}
}

// TestStrictECDSAPublicKey checks the X9.62 uncompressed point parser:
// explicit length + 0x04 prefix + on-curve check.
func TestStrictECDSAPublicKey(t *testing.T) {
	// The Figure 1 vector's ECDSA public key component.
	point := mustHex(t, Vec1Pub)[1312:]
	if len(point) != 65 || point[0] != 0x04 {
		t.Fatalf("bad vector point fixture")
	}
	pub, err := parseECDSAPublicKey(point)
	if err != nil {
		t.Fatalf("P-256 point parse rejected: %v", err)
	}
	pubBytes, err := pub.Bytes()
	if err != nil {
		t.Fatalf("pub.Bytes: %v", err)
	}
	if !bytes.Equal(pubBytes, point) {
		t.Error("parsed point does not re-serialize to the input")
	}

	cases := []struct {
		name string
		data []byte
	}{
		{"missing 0x04 prefix", append([]byte{0x03}, point[1:]...)},
		{"wrong length", point[:64]},
		{"off-curve point", append([]byte{0x04}, make([]byte, 64)...)},
		{"empty", nil},
	}
	for _, tc := range cases {
		if _, err := parseECDSAPublicKey(tc.data); err == nil {
			t.Errorf("%s: accepted malformed ECDSA public key", tc.name)
		}
	}
}

// -----------------------------------------------------------------------------
// Serialization
// -----------------------------------------------------------------------------

func TestSerializationRoundTrip(t *testing.T) {
	names := []string{MLDSA44ES256, MLDSA65ES256, MLDSA65ES384, MLDSA87ES384, MLDSA44Ed25519}
	for _, name := range names {
		k, err := GenerateKey(name)
		if err != nil {
			t.Fatalf("%s: GenerateKey: %v", name, err)
		}
		pubBytes, err := SerializePublicKey(k)
		if err != nil {
			t.Fatalf("%s: SerializePublicKey: %v", name, err)
		}
		privBytes, err := SerializePrivateKey(k)
		if err != nil {
			t.Fatalf("%s: SerializePrivateKey: %v", name, err)
		}
		pub2, err := DeserializePublicKey(name, pubBytes)
		if err != nil {
			t.Fatalf("%s: DeserializePublicKey: %v", name, err)
		}
		priv2, err := DeserializePrivateKey(name, privBytes)
		if err != nil {
			t.Fatalf("%s: DeserializePrivateKey: %v", name, err)
		}
		pubBytes2, err := SerializePublicKey(pub2)
		if err != nil {
			t.Fatalf("%s: re-serialize public: %v", name, err)
		}
		privBytes2, err := SerializePrivateKey(priv2)
		if err != nil {
			t.Fatalf("%s: re-serialize private: %v", name, err)
		}
		if !bytes.Equal(pubBytes, pubBytes2) {
			t.Errorf("%s: public key round-trip differs", name)
		}
		if !bytes.Equal(privBytes, privBytes2) {
			t.Errorf("%s: private key round-trip differs", name)
		}
		// A key deserialized from the private form signs and verifies.
		msg := []byte("serialization round-trip")
		sig, err := priv2.Sign(msg)
		if err != nil {
			t.Fatalf("%s: Sign after deserialize: %v", name, err)
		}
		if err := Verify(name, pub2, msg, sig); err != nil {
			t.Errorf("%s: Verify after deserialize failed: %v", name, err)
		}
		// Wrong-size inputs are rejected.
		if _, err := DeserializePublicKey(name, pubBytes[:len(pubBytes)-1]); err == nil {
			t.Errorf("%s: accepted a truncated public key", name)
		}
		if _, err := DeserializePrivateKey(name, privBytes[:len(privBytes)-1]); err == nil {
			t.Errorf("%s: accepted a truncated private key", name)
		}
		if _, err := DeserializePublicKey("ML-DSA-44", pubBytes); err == nil {
			t.Errorf("%s: accepted a pure ML-DSA name", name)
		}
	}
}

// TestSerializeRejectsNilMaterial checks fail-closed serialization of
// zero-value keys.
func TestSerializeRejectsNilMaterial(t *testing.T) {
	if _, err := SerializePublicKey(&Key{}); err == nil {
		t.Error("SerializePublicKey accepted an empty key")
	}
	if _, err := SerializePrivateKey(&Key{}); err == nil {
		t.Error("SerializePrivateKey accepted an empty key")
	}
	if _, err := SerializePublicKey(nil); err == nil {
		t.Error("SerializePublicKey accepted nil")
	}
}

// TestParseJWKVectorHelpers sanity-checks the vector constants themselves
// (sizes implied by the draft tables).
func TestVectorConstantSizes(t *testing.T) {
	if got := len(mustB64(t, Vec1JWKPriv)); got != 83 {
		t.Errorf("Vec1JWKPriv = %d bytes, want 83", got)
	}
	if got := len(mustB64(t, Vec2JWKPriv)); got != 64 {
		t.Errorf("Vec2JWKPriv = %d bytes, want 64", got)
	}
	if got := len(mustHex(t, Vec1Sig)); got != 2420+71 {
		t.Errorf("Vec1Sig = %d bytes, want 2491", got)
	}
	if got := len(mustHex(t, Vec2Sig)); got != 2420+64 {
		t.Errorf("Vec2Sig = %d bytes, want 2484", got)
	}
	if !strings.HasPrefix(Vec1JWS, "eyJhbGciOiJNTC1EU0EtNDQtRVMyNTYi") {
		t.Error("Vec1JWS header does not carry the composite alg")
	}
	if !strings.HasPrefix(Vec2JWS, "eyJhbGciOiJNTC1EU0EtNDQtRWQyNTUxOSI") {
		t.Error("Vec2JWS header does not carry the composite alg")
	}
}
