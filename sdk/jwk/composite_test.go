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

package jwk

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	golangjwt "github.com/golang-jwt/jwt/v5"

	"zntr.io/solid/sdk/compsig"
)

// -----------------------------------------------------------------------------
// Draft test vectors
//
// Verbatim constants from draft-ietf-jose-pq-composite-sigs-07 Appendix A.1,
// Figures 1 (ML-DSA-44-ES256) and 2 (ML-DSA-44-Ed25519): the AKP JWK, the
// JWS, and the raw to-be-signed string.
// -----------------------------------------------------------------------------

// ---- Vec1: draft Appendix A.1 JWK / JWS / to-be-signed ----
const (
	Vec1JWK = "{\"kid\":\"bJ8aA7ZIsHYNGb4GVaIxupyHLmFNuU1jThxqAXK0Sio\",\"kty\":\"AKP\"" +
		",\"alg\":\"ML-DSA-44-ES256\",\"pub\":\"unH59k4RuutY-pxvu24U5h8YZD2rSVtHU" +
		"5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8" +
		"l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2So" +
		"MP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJ" +
		"AsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQzqPg7oPCyXEE8bjnJbrfWkbNNN84" +
		"38e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1" +
		"DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_r" +
		"WcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmE" +
		"PvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNY" +
		"A1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQ" +
		"w-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrE" +
		"KZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jL" +
		"gn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npuSo" +
		"NTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbA" +
		"Nntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VB" +
		"oc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21f" +
		"obQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4" +
		"_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC" +
		"7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1B" +
		"Ms6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_" +
		"zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn" +
		"8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu675y" +
		"tIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8H" +
		"sZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0" +
		"F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQRrF9Hy4SxCR" +
		"_i85uVjpEDydwN9gS3rM6D0oTlF2JjClk_jQuL-Gn-bjufrSnwPnhYrzjNXazFezsu2QGg3v" +
		"1H1\",\"priv\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAwMQIBAQQgAAA" +
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGgCgYIKoZIzj0DAQc\"}"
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
	Vec1TBS = "65794a68624763694f694a4e54433145553045744e44517452564d794e5459694c434a72" +
		"615751694f694a69536a68685154646153584e4957553548596a5248566d464a65485677" +
		"6555684d62555a4f64565578616c526f654846425745737755326c76496e302e5358516e" +
		"6379426849475268626d646c636d39316379426964584e70626d567a63797767526e4a76" +
		"5a473873494764766157356e4947393164434235623356794947527662334975"
	Vec1Kid = "bJ8aA7ZIsHYNGb4GVaIxupyHLmFNuU1jThxqAXK0Sio"
)

// ---- Vec2: draft Appendix A.1 JWK / JWS / to-be-signed ----
const (
	Vec2JWK = "{\"kid\":\"5ETztyaAQkvflhmjJ6mtdwlWEb3Nr4ymcDpN8eXQ8h4\",\"kty\":\"AKP\"" +
		",\"alg\":\"ML-DSA-44-Ed25519\",\"pub\":\"unH59k4RuutY-pxvu24U5h8YZD2rSVt" +
		"HU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lhu" +
		"k8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2" +
		"SoMP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oS" +
		"WJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQzqPg7oPCyXEE8bjnJbrfWkbNNN" +
		"8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_" +
		"t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG" +
		"_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5m" +
		"mEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqSK-6_xZv" +
		"NYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7G" +
		"dQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxk" +
		"rEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3" +
		"jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npu" +
		"SoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXD" +
		"bANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4" +
		"VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq2" +
		"1fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nq" +
		"b4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJ" +
		"WC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E" +
		"1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCp" +
		"i_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1c" +
		"Wn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu67" +
		"5ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp" +
		"8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1" +
		"j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7gEWzw4MFRrndjbDTtqJ7zOtqQ" +
		"tYqOo0CpvDXNlMhV3HeJDpjrASKGLWdop\",\"priv\":\"AAAAAAAAAAAAAAAAAAAAAAAAA" +
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}"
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
	Vec2TBS = "65794a68624763694f694a4e54433145553045744e445174525751794e5455784f534973" +
		"496d74705a434936496a56465648703065574642555774325a6d786f6257704b4e6d3130" +
		"5a486473563056694d3035794e486c7459305277546a686c574645346144516966512e53" +
		"58516e6379426849475268626d646c636d39316379426964584e70626d567a6379776752" +
		"6e4a765a473873494764766157356e4947393164434235623356794947527662334975"
	Vec2Kid = "5ETztyaAQkvflhmjJ6mtdwlWEb3Nr4ymcDpN8eXQ8h4"
)

// -----------------------------------------------------------------------------
// CompositeKey: JWK round-trip
// -----------------------------------------------------------------------------

func TestCompositeJWKRoundTrip(t *testing.T) {
	names := []string{MLDSA44ES256, MLDSA65ES256, MLDSA65ES384, MLDSA87ES384, MLDSA44Ed25519}
	for _, name := range names {
		ck, err := compsig.GenerateKey(name)
		if err != nil {
			t.Fatalf("%s: GenerateKey: %v", name, err)
		}
		jk, err := NewCompositeKey(ck)
		if err != nil {
			t.Fatalf("%s: NewCompositeKey: %v", name, err)
		}
		if err := jk.Set(KeyIDKey, "kid-"+name); err != nil {
			t.Fatalf("%s: Set kid: %v", name, err)
		}
		if jk.KeyType().String() != akpKty {
			t.Errorf("%s: KeyType = %q, want AKP", name, jk.KeyType())
		}
		if jk.AlgorithmName() != name {
			t.Errorf("%s: AlgorithmName = %q", name, jk.AlgorithmName())
		}
		if _, ok := jk.Algorithm(); !ok {
			t.Errorf("%s: Algorithm() not resolved", name)
		}

		data, err := json.Marshal(jk)
		if err != nil {
			t.Fatalf("%s: marshal: %v", name, err)
		}
		// Private material is never serialized.
		if strings.Contains(string(data), "priv") {
			t.Errorf("%s: marshaled JWK carries private material: %s", name, data)
		}

		// A JWK carrying the priv member round-trips with private material.
		privBytes, err := compsig.SerializePrivateKey(ck)
		if err != nil {
			t.Fatalf("%s: SerializePrivateKey: %v", name, err)
		}
		var members map[string]any
		if err := json.Unmarshal(data, &members); err != nil {
			t.Fatalf("%s: unmarshal: %v", name, err)
		}
		members["priv"] = base64.RawURLEncoding.EncodeToString(privBytes)
		withPriv, err := json.Marshal(members)
		if err != nil {
			t.Fatalf("%s: marshal: %v", name, err)
		}
		parsed, err := ParseCompositeJWK(withPriv)
		if err != nil {
			t.Fatalf("%s: ParseCompositeJWK: %v", name, err)
		}
		if parsed.AlgorithmName() != name {
			t.Errorf("%s: parsed AlgorithmName = %q", name, parsed.AlgorithmName())
		}
		if kid, ok := parsed.KeyID(); !ok || kid != "kid-"+name {
			t.Errorf("%s: parsed kid = %q (ok=%v)", name, kid, ok)
		}
		if parsed.PrivateKey() == nil {
			t.Errorf("%s: parsed key lost its private material", name)
		}

		// Sign and verify through the registered golang-jwt method.
		m := golangjwt.GetSigningMethod(name)
		if m == nil {
			t.Fatalf("%s: signing method not registered", name)
		}
		tok := golangjwt.NewWithClaims(m, golangjwt.MapClaims{"sub": "alice"})
		signed, err := tok.SignedString(jk)
		if err != nil {
			t.Fatalf("%s: SignedString: %v", name, err)
		}
		pub, err := jk.PublicKey()
		if err != nil {
			t.Fatalf("%s: PublicKey: %v", name, err)
		}
		parsedTok, err := golangjwt.Parse(signed, func(*golangjwt.Token) (any, error) {
			return pub, nil
		}, golangjwt.WithValidMethods([]string{name}))
		if err != nil || !parsedTok.Valid {
			t.Errorf("%s: golang-jwt round-trip failed: %v (valid=%v)", name, err, parsedTok != nil && parsedTok.Valid)
		}
	}
}

// TestCompositeJWKPublicOnly checks that the public-only view carries no
// private material and that a JWK without the priv member parses
// public-only.
func TestCompositeJWKPublicOnly(t *testing.T) {
	ck, err := compsig.GenerateKey(MLDSA44Ed25519)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	jk, err := NewCompositeKey(ck)
	if err != nil {
		t.Fatalf("NewCompositeKey: %v", err)
	}
	pub, err := jk.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	if pk, ok := pub.(*CompositeKey); !ok {
		t.Fatalf("PublicKey returned %T, want *CompositeKey", pub)
	} else if pk.PrivateKey() != nil {
		t.Error("PublicKey output carries private material")
	}
	data, err := json.Marshal(pub)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(data), "priv") {
		t.Errorf("public JWK carries private material: %s", data)
	}
	// A public-only key cannot sign.
	if _, err := golangjwt.NewWithClaims(SigningMethodMLDSA44Ed25519, golangjwt.MapClaims{}).SignedString(pub); err == nil {
		t.Error("signed with a public-only key")
	}

	// A JWK without the priv member parses public-only.
	var m map[string]any
	if err := json.Unmarshal([]byte(Vec1JWK), &m); err != nil {
		t.Fatalf("vector JWK unmarshal: %v", err)
	}
	delete(m, "priv")
	noPriv, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	parsed, err := ParseCompositeJWK(noPriv)
	if err != nil {
		t.Fatalf("ParseCompositeJWK: %v", err)
	}
	if parsed.PrivateKey() != nil {
		t.Error("priv-less JWK parsed with private material")
	}
	if parsed.CompositePublicKey() == nil {
		t.Error("priv-less JWK lost its public material")
	}
}

// TestCompositeJWKRejectsBadInput checks the fail-closed parse gates.
func TestCompositeJWKRejectsBadInput(t *testing.T) {
	// The Figure 1 vector JWK with its members intact.
	var vec map[string]any
	if err := json.Unmarshal([]byte(Vec1JWK), &vec); err != nil {
		t.Fatalf("vector JWK unmarshal: %v", err)
	}
	withMember := func(mutate func(m map[string]any)) []byte {
		m := map[string]any{}
		for k, v := range vec {
			m[k] = v
		}
		mutate(m)
		data, err := json.Marshal(m)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return data
	}
	truncate := func(s string, n int) string {
		if len(s) <= n {
			t.Fatalf("member too short to truncate")
		}
		return s[:len(s)-n]
	}

	cases := []struct {
		name string
		data []byte
	}{
		{"pure ML-DSA alg", withMember(func(m map[string]any) { m["alg"] = "ML-DSA-44" })},
		{"unknown alg", withMember(func(m map[string]any) { m["alg"] = "ML-DSA-99-ES256" })},
		{"missing pub", withMember(func(m map[string]any) { delete(m, "pub") })},
		{"wrong kty", withMember(func(m map[string]any) { m["kty"] = "RSA" })},
		{"wrong-size pub", withMember(func(m map[string]any) { m["pub"] = truncate(m["pub"].(string), 8) })},
		{"wrong-size priv", withMember(func(m map[string]any) { m["priv"] = truncate(m["priv"].(string), 8) })},
		{"seed/pub mismatch", withMember(func(m map[string]any) {
			// Same traditional component (ECDSA d=1), different ML-DSA seed.
			ecPriv, err := hex.DecodeString("303102010104200000000000000000000000000000000000000000000000000000000000000001a00a06082a8648ce3d030107")
			if err != nil {
				t.Fatalf("hex: %v", err)
			}
			mismatch := append(bytes.Repeat([]byte{0x01}, 32), ecPriv...)
			m["priv"] = base64.RawURLEncoding.EncodeToString(mismatch)
		})},
	}
	for _, tc := range cases {
		if _, err := ParseCompositeJWK(tc.data); err == nil {
			t.Errorf("%s: accepted malformed JWK", tc.name)
		}
	}
}

// -----------------------------------------------------------------------------
// Draft Appendix A.1 JWS vectors
// -----------------------------------------------------------------------------

func TestCompositeVectorJWS(t *testing.T) {
	cases := []struct {
		jwkJSON string
		jws     string
		tbs     string
		kid     string
		alg     string
	}{
		{Vec1JWK, Vec1JWS, Vec1TBS, Vec1Kid, MLDSA44ES256},
		{Vec2JWK, Vec2JWS, Vec2TBS, Vec2Kid, MLDSA44Ed25519},
	}
	for _, tc := range cases {
		k, err := ParseCompositeJWK([]byte(tc.jwkJSON))
		if err != nil {
			t.Fatalf("%s: ParseCompositeJWK: %v", tc.alg, err)
		}

		parts := strings.Split(tc.jws, ".")
		if len(parts) != 3 {
			t.Fatalf("%s: vector JWS is not compact: %d parts", tc.alg, len(parts))
		}
		signingString := parts[0] + "." + parts[1]

		// The draft's raw_to_be_signed is the hex of the JWS signing input.
		if hex.EncodeToString([]byte(signingString)) != tc.tbs {
			t.Errorf("%s: signing input does not match the draft raw_to_be_signed", tc.alg)
		}

		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			t.Fatalf("%s: signature decode: %v", tc.alg, err)
		}

		m := golangjwt.GetSigningMethod(tc.alg)
		if m == nil {
			t.Fatalf("%s: signing method not registered", tc.alg)
		}
		if err := m.Verify(signingString, sig, k); err != nil {
			t.Errorf("%s: vector JWS signature verification failed: %v", tc.alg, err)
		}

		// Header alg and kid match the vector JWK.
		hdrJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err != nil {
			t.Fatalf("%s: header decode: %v", tc.alg, err)
		}
		var hdr struct {
			Alg string `json:"alg"`
			Kid string `json:"kid"`
		}
		if err := json.Unmarshal(hdrJSON, &hdr); err != nil {
			t.Fatalf("%s: header unmarshal: %v", tc.alg, err)
		}
		if hdr.Alg != tc.alg {
			t.Errorf("%s: header alg = %q", tc.alg, hdr.Alg)
		}
		if hdr.Kid != tc.kid {
			t.Errorf("%s: header kid = %q, want %q", tc.alg, hdr.Kid, tc.kid)
		}
	}
}

// -----------------------------------------------------------------------------
// Signing method key handling
// -----------------------------------------------------------------------------

func TestCompositeSigningMethodRejectsWrongKey(t *testing.T) {
	ck, err := compsig.GenerateKey(MLDSA44ES256)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	jk, err := NewCompositeKey(ck)
	if err != nil {
		t.Fatalf("NewCompositeKey: %v", err)
	}
	pub, err := jk.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}

	// Sign with a public-only CompositeKey.
	if _, err := SigningMethodMLDSA44ES256.Sign("payload", pub); err == nil {
		t.Error("signed with a public-only key")
	}
	// Sign with a raw *compsig.Key carrying private material.
	if _, err := SigningMethodMLDSA44ES256.Sign("payload", ck); err != nil {
		t.Errorf("signing with *compsig.Key failed: %v", err)
	}
	// Sign with a method whose algorithm does not match the key.
	if _, err := SigningMethodMLDSA65ES256.Sign("payload", jk); err == nil {
		t.Error("signed with a mismatched signing method")
	}

	// Verify a signature made under another algorithm's key.
	ck65, err := compsig.GenerateKey(MLDSA65ES256)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	jk65, err := NewCompositeKey(ck65)
	if err != nil {
		t.Fatalf("NewCompositeKey: %v", err)
	}
	sig, err := ck65.Sign([]byte("payload"))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := SigningMethodMLDSA44ES256.Verify("payload", sig, jk65); err == nil {
		t.Error("verified a signature made under a different algorithm")
	}
	// Verify with a public-only view of the signing key.
	if err := SigningMethodMLDSA44ES256.Verify("payload", sig, pub); err == nil {
		t.Error("verified across algorithms via public view")
	}
	// The same algorithm verifies.
	if err := SigningMethodMLDSA65ES256.Verify("payload", sig, jk65); err != nil {
		t.Errorf("same-algorithm verification failed: %v", err)
	}
}

// -----------------------------------------------------------------------------
// Parse routing
// -----------------------------------------------------------------------------

func TestParseCompositeRouting(t *testing.T) {
	// A single composite AKP JWK.
	set, err := Parse([]byte(Vec1JWK))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if set.Len() != 1 {
		t.Fatalf("Parse: set length %d, want 1", set.Len())
	}
	k, ok := set.Key(0)
	if !ok {
		t.Fatal("Parse: no key at 0")
	}
	if _, isComposite := k.(*CompositeKey); !isComposite {
		t.Errorf("Parse routed an AKP entry to %T, want *CompositeKey", k)
	}

	// A JWKS carrying a composite AKP entry alongside a standard entry.
	ecJWK := `{"kty":"EC","crv":"P-256","x":"h6jud8ozOJ93MvHZCxvGZnOVHLeTX-3K9LkAvKy1RSs","y":"yY0UQDLFPM8OAgkOYfotwzXCGXtBYinBk1EURJQ7ONk"}`
	jwks := `{"keys":[` + Vec1JWK + `,` + ecJWK + `]}`
	set, err = Parse([]byte(jwks))
	if err != nil {
		t.Fatalf("Parse JWKS: %v", err)
	}
	if set.Len() != 2 {
		t.Fatalf("Parse JWKS: set length %d, want 2", set.Len())
	}
	k0, _ := set.Key(0)
	if _, isComposite := k0.(*CompositeKey); !isComposite {
		t.Errorf("JWKS entry 0 routed to %T, want *CompositeKey", k0)
	}

	// A pure ML-DSA AKP JWK is no longer a supported key: the AKP parser
	// rejects the non-composite alg.
	pureJWK := `{"kty":"AKP","alg":"ML-DSA-44","kid":"pure","pub":"unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQzqPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQRrF9Hy4SxCR_i85uVjpEDydwN9gS3rM6D0oTlF2JjClk_jQuL-Gn-bjufrSnwPnhYrzjNXazFezsu2QGg3v1H1"}`
	if _, err := Parse([]byte(pureJWK)); err == nil {
		t.Error("Parse accepted a pure ML-DSA AKP JWK")
	}
}
