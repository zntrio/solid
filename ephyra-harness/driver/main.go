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
// KIND, either express or implied. See the License for the
// specific language governing permissions and limitations
// under the License.

// ({"id":N,...,"panic":"..."} on a recovered panic).
package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"google.golang.org/protobuf/encoding/protojson"

	clientv1 "zntr.io/solid/api/oidc/client/v1"
	flowv1 "zntr.io/solid/api/oidc/flow/v1"
	tokenv1 "zntr.io/solid/api/oidc/token/v1"
	"zntr.io/solid/oidc"
	"zntr.io/solid/sdk/cimd"
	"zntr.io/solid/sdk/dpop"
	"zntr.io/solid/sdk/jwk"
	"zntr.io/solid/sdk/pairwise"
	"zntr.io/solid/sdk/pkce"
	"zntr.io/solid/sdk/resourcemetadata"
	"zntr.io/solid/sdk/sdtoken"
	"zntr.io/solid/sdk/sdtoken/sdcwt"
	"zntr.io/solid/sdk/token"
	tokenhpke "zntr.io/solid/sdk/token/hpke"
	"zntr.io/solid/sdk/types"
)

type response struct {
	ID     int64           `json:"id"`
	Str    string          `json:"str"`
	Str2   string          `json:"str2"`
	Strs   []string        `json:"strs,omitempty"`
	Ok     bool            `json:"ok"`
	Err    string          `json:"err,omitempty"`
	Panic  string          `json:"panic,omitempty"`
	Client json.RawMessage `json:"client,omitempty"`
}

type request struct {
	ID   int64           `json:"id"`
	Op   string          `json:"op"`
	Arg  string          `json:"arg,omitempty"`
	Arg2 string          `json:"arg2,omitempty"`
	Args json.RawMessage `json:"args,omitempty"`
}

func main() {
	in := bufio.NewReaderSize(os.Stdin, 1<<22)
	out := bufio.NewWriterSize(os.Stdout, 1<<22)
	dec := json.NewDecoder(in)
	for dec.More() {
		var req request
		if err := dec.Decode(&req); err != nil {
			return
		}
		res := call(&req)
		res.ID = req.ID
		b, merr := json.Marshal(res)
		if merr != nil {
			fmt.Fprintf(os.Stderr, "driver: marshal response: %v\n", merr)
			return
		}
		if _, werr := out.Write(append(b, '\n')); werr != nil {
			fmt.Fprintf(os.Stderr, "driver: write response: %v\n", werr)
			return
		}
		if ferr := out.Flush(); ferr != nil {
			fmt.Fprintf(os.Stderr, "driver: flush response: %v\n", ferr)
			return
		}
	}
}

func call(req *request) (res response) {
	defer func() {
		if r := recover(); r != nil {
			res = response{Panic: fmt.Sprintf("%v", r)}
		}
	}()

	switch req.Op {
	case "echo":
		res.Str = req.Arg
	case "jarm_encode":
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		var resp flowv1.AuthorizeResponse
		if err := json.Unmarshal(req.Args, &resp); err != nil {
			res.Err = err.Error()
			return res
		}
		// args may carry a "foreign": true flag via Arg2.
		enc := f.jarmEnc
		if req.Arg2 == "foreign" {
			enc = f.jarmForeign
		}
		raw, eerr := enc.Encode(context.Background(), req.Arg, &resp)
		res.Str = raw
		res.Err = errString(eerr)
	case "jarm_decode":
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		dec, derr := f.jarmDec.Decode(context.Background(), req.Arg2, req.Arg)
		res.Err = errString(derr)
		if derr == nil {
			b, merr := json.Marshal(dec)
			if merr != nil {
				res.Err = merr.Error()
			} else {
				res.Client = b
			}
		}
	case "sf_format_disclosures":
		res.Str = sdtoken.FormatDisclosuresField(parseJSONStrings(req.Args))
	case "sf_parse_disclosures":
		v, err := sdtoken.ParseDisclosuresField(parseJSONStrings(req.Args))
		res.Strs = v
		res.Err = errString(err)
	case "sf_format_keybinding":
		res.Str = sdtoken.FormatKeyBindingField(req.Arg)
	case "sf_parse_keybinding":
		s, err := sdtoken.ParseKeyBindingField(req.Arg)
		res.Str = s
		res.Err = errString(err)
	case "pkce_generate":
		verifier, challenge, err := pkce.CodeVerifier()
		res.Str = verifier
		res.Str2 = challenge
		res.Err = errString(err)
	case "pkce_validate":
		ok, err := pkce.Validate(req.Arg, req.Arg2)
		res.Ok = ok
		res.Err = errString(err)
	case "pairwise_hash":
		s, err := pairwise.Hash([]byte(req.Arg2)).Encode(req.Arg, "")
		res.Str = s
		res.Err = errString(err)
	case "pairwise_hash2":
		s, err := pairwise.Hash([]byte(req.Args)).Encode(req.Arg, req.Arg2)
		res.Str = s
		res.Err = errString(err)
	case "cimd_decode":
		d, err := cimd.DecodeDocument(req.Args)
		res.Err = errString(err)
		if err == nil {
			b, merr := json.Marshal(d)
			if merr != nil {
				res.Err = merr.Error()
			} else {
				res.Client = b
			}
		}
	case "cimd_to_client":
		d, derr := cimd.DecodeDocument(req.Args)
		if derr != nil {
			res.Err = derr.Error()
			return res
		}
		c, cerr := d.ToClient()
		res.Err = errString(cerr)
		if cerr == nil {
			b, merr := json.Marshal(c)
			if merr != nil {
				res.Err = merr.Error()
			} else {
				res.Client = b
			}
		}
	case "cimd_policy_apply":
		// args: [policy, doc] as a two-element JSON array.
		var pair [2]json.RawMessage
		if err := json.Unmarshal(req.Args, &pair); err != nil {
			res.Err = "policy_apply args must be [policy, doc]: " + err.Error()
			return res
		}
		p, perr := cimd.DecodePolicy(pair[0])
		if perr != nil {
			res.Err = perr.Error()
			return res
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(pair[1], &doc); err != nil {
			res.Err = "doc must be a JSON object: " + err.Error()
			return res
		}
		out, aerr := p.Apply(doc)
		res.Err = errString(aerr)
		if aerr == nil {
			b, merr := json.Marshal(out)
			if merr != nil {
				res.Err = merr.Error()
			} else {
				res.Client = b
			}
		}
	case "wellknown_url":
		s, err := resourcemetadata.WellKnownURL(req.Arg, req.Arg2)
		res.Str = s
		res.Err = errString(err)
	case "prmetadata_decode":
		m, err := resourcemetadata.DecodeProtectedResourceMetadata(req.Args)
		res.Err = errString(err)
		if err == nil {
			b, merr := json.Marshal(m)
			if merr != nil {
				res.Err = merr.Error()
			} else {
				res.Client = b
			}
		}
	case "secure_compare":
		res.Ok = types.SecureCompareString(req.Arg, req.Arg2)
	case "types_contains":
		res.Ok = types.Contains(parseJSONStrings(req.Args), req.Arg)
	case "stringarray_ops":
		// args: {"list": [...], "item": "...", "op": "contains|add|remove|hasoneof|hasall"}
		var sa struct {
			List []string `json:"list"`
			Item string   `json:"item"`
			Op   string   `json:"op"`
		}
		if err := json.Unmarshal(req.Args, &sa); err != nil {
			res.Err = err.Error()
			return res
		}
		arr := types.StringArray(sa.List)
		switch sa.Op {
		case "contains":
			res.Ok = arr.Contains(sa.Item)
		case "add":
			arr.AddIfNotContains(sa.Item)
			res.Strs = arr
		case "remove":
			arr.Remove(sa.Item)
			res.Strs = arr
		case "hasoneof":
			res.Ok = arr.HasOneOf(sa.Item)
		case "hasall":
			res.Ok = arr.HasAll(sa.Item)
		default:
			res.Err = "unknown stringarray op: " + sa.Op
		}
	case "is_client_id_url":
		res.Ok = cimd.IsClientIdentifierURL(req.Arg)
	case "jwk_parse":
		set, err := jwk.Parse(req.Args)
		res.Err = errString(err)
		if err == nil {
			b, merr := json.Marshal(set)
			if merr != nil {
				res.Err = merr.Error()
			} else {
				res.Client = b
			}
		}
	case "jwk_parse_akp":
		key, err := jwk.ParseCompositeJWK(req.Args)
		res.Err = errString(err)
		if err == nil {
			b, merr := json.Marshal(key)
			if merr != nil {
				res.Err = merr.Error()
			} else {
				res.Client = b
			}
		}
	case "sdjwt_issue":
		// args: claims object.
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		// args: {"claims": {...}, "disclosable": ["key", ...]} — the
		// listed top-level keys are wrapped as sdtoken.Disclosable so the
		// issuer redacts them.
		var raw struct {
			Claims      map[string]any `json:"claims"`
			Disclosable []string       `json:"disclosable"`
		}
		if err := json.Unmarshal(req.Args, &raw); err != nil {
			res.Err = err.Error()
			return res
		}
		claims := raw.Claims
		if claims == nil {
			claims = map[string]any{}
		}
		for _, k := range raw.Disclosable {
			if v, ok := claims[k]; ok {
				claims[k] = sdtoken.Disclosable{Value: v}
			}
		}
		// Key binding fixture: inject cnf.jwk (holder public key) so the
		// KB verifier can route the KB-JWT signature.
		claims["cnf"] = map[string]any{"jwk": json.RawMessage(f.holderPubJWK)}
		sd, disclosures, ierr := f.sdIssuer.Issue(context.Background(), claims)
		res.Str = sd
		res.Strs = disclosures
		res.Err = errString(ierr)
	case "sdjwt_present":
		// args: [issued, selected...] as array.
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		var parts []string
		if err := json.Unmarshal(req.Args, &parts); err != nil {
			res.Err = err.Error()
			return res
		}
		if len(parts) == 0 {
			res.Err = "need [issued, selected...]"
			return res
		}
		pres, perr := f.sdHolder.Present(context.Background(), parts[0], parts[1:]...)
		res.Str = pres
		res.Err = errString(perr)
	case "sdjwt_verify":
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		verif := f.sdVerifier
		if req.Arg2 == "nokb" {
			verif = f.sdVerifierN
		}
		claims, verr := verif.Verify(context.Background(), req.Arg)
		res.Err = errString(verr)
		if verr == nil {
			b, merr := json.Marshal(claims)
			if merr != nil {
				res.Err = merr.Error()
			} else {
				res.Client = b
			}
		}
	case "sdjwt_keybind":
		// args: [presentation, nonce, audience, iat]; returns SD-JWT+KB.
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		var parts [4]json.RawMessage
		if err := json.Unmarshal(req.Args, &parts); err != nil {
			res.Err = err.Error()
			return res
		}
		var pres, nonce, audience string
		var iat int64
		_ = json.Unmarshal(parts[0], &pres)
		_ = json.Unmarshal(parts[1], &nonce)
		_ = json.Unmarshal(parts[2], &audience)
		_ = json.Unmarshal(parts[3], &iat)
		kb, kerr := f.sdHolder.KeyBind(context.Background(), pres, nonce, audience, iat)
		res.Str = kb
		res.Err = errString(kerr)
	case "sdjwt_verify_kb":
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		claims, verr := f.sdVerifierKB.Verify(context.Background(), req.Arg)
		res.Err = errString(verr)
		if verr == nil {
			b, merr := json.Marshal(claims)
			if merr != nil {
				res.Err = merr.Error()
			} else {
				res.Client = b
			}
		}
	case "jwsreq_encode":
		// args: AuthorizationRequest JSON (protojson camelCase names).
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		var ar flowv1.AuthorizationRequest
		if uerr := protojson.Unmarshal(req.Args, &ar); uerr != nil {
			// tolerate snake_case too
			if uerr2 := json.Unmarshal(req.Args, &ar); uerr2 != nil {
				res.Err = "unable to decode request: " + uerr.Error()
				return res
			}
		}
		raw, eerr := f.reqEnc.Encode(context.Background(), &ar)
		res.Str = raw
		res.Err = errString(eerr)
	case "jwsreq_decode":
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		req, derr := f.reqDec.Decode(context.Background(), req.Arg)
		res.Err = errString(derr)
		if derr == nil {
			b, merr := json.Marshal(req)
			if merr != nil {
				res.Err = merr.Error()
			} else {
				res.Client = b
			}
		}
	case "sdcwt_issue":
		// args: {"claims": {...}, "disclosable": ["k", ...]} — claims keys
		// are strings; mapped to map[any]any with Disclosable wrappers.
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		var raw struct {
			Claims      map[string]any `json:"claims"`
			Disclosable []string       `json:"disclosable"`
		}
		if uerr := json.Unmarshal(req.Args, &raw); uerr != nil {
			res.Err = uerr.Error()
			return res
		}
		claims := map[any]any{}
		for k, v := range raw.Claims {
			claims[k] = v
		}
		for _, k := range raw.Disclosable {
			if v, ok := claims[k]; ok {
				claims[k] = sdtoken.Disclosable{Value: v}
			}
		}
		claims[uint64(sdcwt.ClaimKeyCnf)] = f.cwtCnf
		issued, disclosures, ierr := f.cwtIssuer.Issue(context.Background(), claims)
		res.Str = base64.RawURLEncoding.EncodeToString(issued)
		res.Strs = make([]string, len(disclosures))
		for i, d := range disclosures {
			res.Strs[i] = base64.RawURLEncoding.EncodeToString(d)
		}
		res.Err = errString(ierr)
	case "sdcwt_present":
		// args: [issued_b64, selected_b64...]
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		var parts []string
		if uerr := json.Unmarshal(req.Args, &parts); uerr != nil || len(parts) == 0 {
			res.Err = "need [issued, selected...]"
			return res
		}
		issued, derr := base64.RawURLEncoding.DecodeString(parts[0])
		if derr != nil {
			res.Err = derr.Error()
			return res
		}
		selected := make([][]byte, 0, len(parts)-1)
		for _, p := range parts[1:] {
			d, derr2 := base64.RawURLEncoding.DecodeString(p)
			if derr2 != nil {
				res.Err = derr2.Error()
				return res
			}
			selected = append(selected, d)
		}
		pres, perr := f.cwtHolder.Present(context.Background(), issued, selected)
		res.Str = base64.RawURLEncoding.EncodeToString(pres)
		res.Err = errString(perr)
	case "sdcwt_keybind":
		// args: [presentation_b64, audience, cnonce]
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		var parts []string
		if uerr := json.Unmarshal(req.Args, &parts); uerr != nil || len(parts) != 3 {
			res.Err = "need [presentation, audience, cnonce]"
			return res
		}
		pres, derr := base64.RawURLEncoding.DecodeString(parts[0])
		if derr != nil {
			res.Err = derr.Error()
			return res
		}
		kbt, kerr := f.cwtHolder.KeyBind(context.Background(), pres, parts[1], []byte(parts[2]))
		res.Str = base64.RawURLEncoding.EncodeToString(kbt)
		res.Err = errString(kerr)
	case "sdcwt_verify":
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		kbt, derr := base64.RawURLEncoding.DecodeString(req.Arg)
		if derr != nil {
			res.Err = derr.Error()
			return res
		}
		claims, verr := f.cwtVerifier.Verify(context.Background(), kbt)
		res.Err = errString(verr)
		if verr == nil {
			// map[any]any is not directly marshalable (SA1026): normalize
			// CBOR claim keys to their JSON-safe string form.
			b, merr := json.Marshal(normalizeCWTClaims(claims))
			if merr != nil {
				res.Err = merr.Error()
			} else {
				res.Client = b
			}
		}
	case "dpop_prove":
		// args: {"htm": "...", "htu": "...", "nonce": "...", "ath": "..."}
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		var in struct {
			HTM   string `json:"htm"`
			HTU   string `json:"htu"`
			Nonce string `json:"nonce"`
			Ath   string `json:"ath"`
		}
		if uerr := json.Unmarshal(req.Args, &in); uerr != nil {
			res.Err = uerr.Error()
			return res
		}
		var opts []dpop.Option
		if in.Nonce != "" {
			opts = append(opts, dpop.WithExpectedNonce(in.Nonce))
		}
		if in.Ath != "" {
			opts = append(opts, dpop.WithTokenValue(in.Ath))
		}
		proof, perr := f.dpopProver.Prove(in.HTM, in.HTU, opts...)
		res.Str = proof
		res.Err = errString(perr)
	case "dpop_verify":
		// args: {"htm": "...", "htu": "...", "proof": "...", "nonce": "...", "ath": "...", "jkt": "..."}
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		var in struct {
			HTM   string `json:"htm"`
			HTU   string `json:"htu"`
			Proof string `json:"proof"`
			Nonce string `json:"nonce"`
			Ath   string `json:"ath"`
			Jkt   string `json:"jkt"`
		}
		if uerr := json.Unmarshal(req.Args, &in); uerr != nil {
			res.Err = uerr.Error()
			return res
		}
		var opts []dpop.Option
		if in.Nonce != "" {
			opts = append(opts, dpop.WithExpectedNonce(in.Nonce))
		}
		if in.Ath != "" {
			opts = append(opts, dpop.WithTokenValue(in.Ath))
		}
		if in.Jkt != "" {
			opts = append(opts, dpop.WithTokenConfirmation(in.Jkt))
		}
		thumb, verr := f.dpopVerifier.Verify(context.Background(), in.HTM, in.HTU, in.Proof, opts...)
		res.Str = thumb
		res.Err = errString(verr)
	case "hpke_encrypt":
		// args: {"alg": "HPKE-0", "enc": "A128GCM" (optional), "claims": {...}}
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		var in struct {
			Alg    string         `json:"alg"`
			Enc    string         `json:"enc"`
			Claims map[string]any `json:"claims"`
		}
		if uerr := json.Unmarshal(req.Args, &in); uerr != nil {
			res.Err = uerr.Error()
			return res
		}
		// Sign the inner at+jwt first.
		if in.Claims == nil {
			in.Claims = map[string]any{}
		}
		inner, serr := f.innerSigner.Sign(context.Background(), in.Claims)
		if serr != nil {
			res.Err = serr.Error()
			return res
		}
		var enc token.Encrypter
		if in.Enc != "" {
			enc = tokenhpke.KeyEncryptionEncrypter(in.Alg, in.Enc, func(context.Context) (jwk.Key, error) { return f.encPrivJWK, nil })
		} else {
			enc = tokenhpke.Encrypter(in.Alg, func(context.Context) (jwk.Key, error) { return f.encPrivJWK, nil })
		}
		encrypted, eerr := enc.Encrypt(context.Background(), "", inner, nil)
		res.Str = encrypted
		res.Err = errString(eerr)
	case "hpke_decrypt_claims":
		// Decrypts and verifies the inner JWT; returns the claims.
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		var claims map[string]any
		cerr := f.hpkeVerifier.Claims(context.Background(), req.Arg, &claims)
		res.Err = errString(cerr)
		if cerr == nil {
			b, merr := json.Marshal(claims)
			if merr != nil {
				res.Err = merr.Error()
			} else {
				res.Client = b
			}
		}
	case "idjag_serialize":
		// args: IdentityAssertionJWTAuthorizationGrant JSON (camelCase).
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		var grant tokenv1.IdentityAssertionJWTAuthorizationGrant
		if uerr := json.Unmarshal(req.Args, &grant); uerr != nil {
			res.Err = uerr.Error()
			return res
		}
		raw, serr := f.idjagSigner.Serialize(context.Background(), &grant)
		res.Str = raw
		res.Err = errString(serr)
	case "idjag_verify":
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		grant, verr := f.idjagVerifier.Verify(context.Background(), req.Arg)
		res.Err = errString(verr)
		if verr == nil {
			b, merr := json.Marshal(grant)
			if merr != nil {
				res.Err = merr.Error()
			} else {
				res.Client = b
			}
		}
	case "cose_sign":
		// args: claims object -> at+cwt COSE_Sign1 (base64url).
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		var claims map[string]any
		if uerr := json.Unmarshal(req.Args, &claims); uerr != nil {
			res.Err = uerr.Error()
			return res
		}
		if claims == nil {
			claims = map[string]any{}
		}
		raw, serr := f.coseSigner.Sign(context.Background(), claims)
		res.Str = raw
		res.Err = errString(serr)
	case "cose_verify_claims":
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		var claims map[string]any
		cerr := f.coseVerifier.Claims(context.Background(), req.Arg, &claims)
		res.Err = errString(cerr)
		if cerr == nil {
			b, merr := json.Marshal(claims)
			if merr != nil {
				res.Err = merr.Error()
			} else {
				res.Client = b
			}
		}
	case "cimd_put_doc":
		// args: [clientIdentifierURL, document JSON object]
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		var pair []json.RawMessage
		if uerr := json.Unmarshal(req.Args, &pair); uerr != nil || len(pair) != 2 {
			res.Err = "need [clientId, doc]"
			return res
		}
		var clientID string
		if uerr := json.Unmarshal(pair[0], &clientID); uerr != nil {
			res.Err = uerr.Error()
			return res
		}
		f.cimdFetch.put(clientID, pair[1])
		res.Ok = true
	case "cimd_resolve":
		// arg2: "policy" routes through the policy resolver.
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		r := f.cimdResolve
		if req.Arg2 == "policy" {
			r = f.cimdPolicyResolve
		}
		client, rerr := r.Resolve(context.Background(), req.Arg)
		res.Err = errString(rerr)
		if rerr == nil {
			b, merr := json.Marshal(client)
			if merr != nil {
				res.Err = merr.Error()
			} else {
				res.Client = b
			}
		}
	case "clientauth_assertion":
		// args: claim overrides {"jti": ..., "sub": ..., "aud": ...,
		// "exp_offset": seconds-from-now, "iat_offset": ...}
		// Signs an ES256 client assertion (client_assertion typ) with the
		// main fixture key, iss=sub=authClientID by default.
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		var in struct {
			Iss       string   `json:"iss"`
			Sub       string   `json:"sub"`
			Aud       string   `json:"aud"`
			AudList   []string `json:"aud_list"`
			Jti       string   `json:"jti"`
			ExpOffset float64  `json:"exp_offset"`
			IatOffset float64  `json:"iat_offset"`
			Exp       float64  `json:"exp"`
			Iat       float64  `json:"iat"`
		}
		if uerr := json.Unmarshal(req.Args, &in); uerr != nil {
			res.Err = uerr.Error()
			return res
		}
		now := float64(time.Now().Unix())
		claims := map[string]any{}
		iss := in.Iss
		if iss == "" {
			iss = authClientID
		}
		sub := in.Sub
		if sub == "" {
			sub = authClientID
		}
		claims["iss"] = iss
		claims["sub"] = sub
		switch {
		case len(in.AudList) > 0:
			if len(in.AudList) == 1 {
				claims["aud"] = in.AudList[0]
			} else {
				claims["aud"] = in.AudList
			}
		case in.Aud != "":
			claims["aud"] = in.Aud
		default:
			claims["aud"] = fixtureIssuer
		}
		if in.Jti != "" {
			claims["jti"] = in.Jti
		} else {
			claims["jti"] = fmt.Sprintf("jti-%d", time.Now().UnixNano())
		}
		switch {
		case in.Exp != 0:
			claims["exp"] = in.Exp
		case in.ExpOffset != 0:
			claims["exp"] = now + in.ExpOffset
		default:
			claims["exp"] = now + 300
		}
		switch {
		case in.Iat != 0:
			claims["iat"] = in.Iat
		case in.IatOffset != 0:
			claims["iat"] = now + in.IatOffset
		default:
			claims["iat"] = now
		}
		raw, serr := f.innerSigner.Sign(context.Background(), claims)
		res.Str = raw
		res.Err = errString(serr)
	case "clientauth_authenticate":
		// arg: the assertion; arg2: optional endpoint override.
		f, err := getFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		authReq := &clientv1.AuthenticateRequest{
			ClientAssertionType: new(string),
			ClientAssertion:     new(string),
		}
		*authReq.ClientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
		*authReq.ClientAssertion = req.Arg
		if req.Arg2 != "" {
			authReq.Endpoint = &req.Arg2
		}
		out, aerr := f.authProcessor.Authenticate(context.Background(), authReq)
		res.Err = errString(aerr)
		if out != nil {
			b, merr := json.Marshal(out)
			if merr != nil {
				res.Err = merr.Error()
			} else {
				res.Client = b
			}
		}
	case "svc_register_client":
		// args: {"redirect_uris": [...], "grants": [...]}
		f, err := getServicesFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		var in struct {
			RedirectUris []string `json:"redirect_uris"`
			Grants       []string `json:"grants"`
		}
		if uerr := json.Unmarshal(req.Args, &in); uerr != nil {
			res.Err = uerr.Error()
			return res
		}
		if len(in.Grants) == 0 {
			in.Grants = []string{"authorization_code", "refresh_token"}
		}
		id, rerr := f.registerClient(context.Background(), in.RedirectUris, in.Grants)
		res.Str = id
		res.Err = errString(rerr)
	case "svc_authorize":
		// args: {"client_id": "...", "verifier": "...", "redirect_uri": "...", "scope": "...", "state": "...", "nonce": "...", "challenge": "S256"|"plain"|"" (override), "audience": "..."}
		// Returns the authorization code (or error).
		f, err := getServicesFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		var in struct {
			ClientId     string `json:"client_id"`
			Verifier     string `json:"verifier"`
			RedirectUri  string `json:"redirect_uri"`
			Scope        string `json:"scope"`
			State        string `json:"state"`
			Nonce        string `json:"nonce"`
			Audience     string `json:"audience"`
			BadChallenge string `json:"bad_challenge"`
		}
		if uerr := json.Unmarshal(req.Args, &in); uerr != nil {
			res.Err = uerr.Error()
			return res
		}
		if in.Scope == "" {
			in.Scope = "openid offline_access profile"
		}
		clientObj, cerr := f.clients.Get(context.Background(), in.ClientId)
		if cerr != nil {
			res.Err = cerr.Error()
			return res
		}
		code, aerr := f.authorizeWithClient(context.Background(), clientObj, in.ClientId, in.Verifier, in.RedirectUri, in.Scope, func(r *flowv1.AuthorizationRequest) {
			if in.State != "" {
				r.State = in.State
			}
			if in.Nonce != "" {
				r.Nonce = in.Nonce
			}
			if in.Audience != "" {
				r.Audience = in.Audience
			}
			switch in.BadChallenge {
			case "wrong_verifier_hash":
				r.CodeChallenge = s256ChallengeOf("totally-different-verifier")
			case "tampered":
				// flip one char of the real challenge
				c := []byte(s256ChallengeOf(in.Verifier))
				if len(c) > 0 {
					if c[0] == 'A' {
						c[0] = 'B'
					} else {
						c[0] = 'A'
					}
				}
				r.CodeChallenge = string(c)
			}
		})
		res.Str = code
		res.Err = errString(aerr)
	case "svc_mint_assertion":
		// args: {"client_id": "...", "aud": "..."} — fresh jti each call.
		f, err := getServicesFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		var in struct {
			ClientId string `json:"client_id"`
			Aud      string `json:"aud"`
		}
		if uerr := json.Unmarshal(req.Args, &in); uerr != nil {
			res.Err = uerr.Error()
			return res
		}
		assertion, serr := f.signAssertion(in.ClientId, func(claims gojwt.MapClaims) {
			if in.Aud != "" {
				claims["aud"] = in.Aud
			}
		})
		res.Str = assertion
		res.Err = errString(serr)
	case "svc_token_code":
		// args: {"client_id": "...", "code": "...", "verifier": "...", "redirect_uri": "...", "assertion": "...", "bad_verifier": "..."}
		f, err := getServicesFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		var in struct {
			ClientId    string `json:"client_id"`
			Code        string `json:"code"`
			Verifier    string `json:"verifier"`
			RedirectUri string `json:"redirect_uri"`
			Assertion   string `json:"assertion"`
			BadVerifier string `json:"bad_verifier"`
		}
		if uerr := json.Unmarshal(req.Args, &in); uerr != nil {
			res.Err = uerr.Error()
			return res
		}
		// Authenticate the client through private_key_jwt.
		assertion := in.Assertion
		if assertion == "" {
			var serr error
			assertion, serr = f.signAssertion(in.ClientId, nil)
			if serr != nil {
				res.Err = serr.Error()
				return res
			}
		}
		assertionType := oidc.AssertionTypeJWTBearer
		endpoint := f.issuer + "/token"
		authRes, aerr := f.clientAuth.Authenticate(context.Background(), &clientv1.AuthenticateRequest{
			ClientAssertionType: &assertionType,
			ClientAssertion:     &assertion,
			Endpoint:            &endpoint,
		})
		if aerr != nil {
			res.Err = aerr.Error()
			return res
		}
		verifier := in.Verifier
		if in.BadVerifier != "" {
			verifier = in.BadVerifier
		}
		tr := &flowv1.TokenRequest{
			Issuer:    f.issuer,
			GrantType: oidc.GrantTypeAuthorizationCode,
			Client:    authRes.Client,
			Grant: &flowv1.TokenRequest_AuthorizationCode{
				AuthorizationCode: &flowv1.GrantAuthorizationCode{
					Code:         in.Code,
					CodeVerifier: verifier,
					RedirectUri:  in.RedirectUri,
				},
			},
			// RFC 9449 section 10: code redemption presents a DPoP
			// confirmation; the fixture thumbprint mirrors the harness.
			TokenConfirmation: &tokenv1.TokenConfirmation{Jkt: svcDPoPJkt},
		}
		out, terr := f.tokenz.Token(context.Background(), tr)
		res.Err = errString(terr)
		if out != nil {
			b, merr := json.Marshal(out)
			if merr != nil {
				res.Err = merr.Error()
			} else {
				res.Client = b
			}
		}
	case "svc_token_refresh":
		// args: {"client_id": "...", "refresh_token": "..."}
		f, err := getServicesFixture()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		var in struct {
			ClientId     string `json:"client_id"`
			RefreshToken string `json:"refresh_token"`
		}
		if uerr := json.Unmarshal(req.Args, &in); uerr != nil {
			res.Err = uerr.Error()
			return res
		}
		assertion, serr := f.signAssertion(in.ClientId, nil)
		if serr != nil {
			res.Err = serr.Error()
			return res
		}
		assertionType := oidc.AssertionTypeJWTBearer
		endpoint := f.issuer + "/token"
		authRes, aerr := f.clientAuth.Authenticate(context.Background(), &clientv1.AuthenticateRequest{
			ClientAssertionType: &assertionType,
			ClientAssertion:     &assertion,
			Endpoint:            &endpoint,
		})
		if aerr != nil {
			res.Err = aerr.Error()
			return res
		}
		tr := &flowv1.TokenRequest{
			Issuer:    f.issuer,
			GrantType: oidc.GrantTypeRefreshToken,
			Client:    authRes.Client,
			Grant: &flowv1.TokenRequest_RefreshToken{
				RefreshToken: &flowv1.GrantRefreshToken{
					RefreshToken: in.RefreshToken,
				},
			},
			// RFC 9449 section 8: key continuity — the refresh is bound to
			// the same DPoP key as the code redemption.
			TokenConfirmation: &tokenv1.TokenConfirmation{Jkt: svcDPoPJkt},
		}
		out, terr := f.tokenz.Token(context.Background(), tr)
		res.Err = errString(terr)
		if out != nil {
			b, merr := json.Marshal(out)
			if merr != nil {
				res.Err = merr.Error()
			} else {
				res.Client = b
			}
		}
	case "sd_digest_key":
		res.Str = sdtoken.DigestKey([]byte(req.Arg))
	case "sd_reserved_key":
		var key any
		if err := json.Unmarshal(req.Args, &key); err != nil {
			res.Err = err.Error()
			return res
		}
		res.Ok = sdtoken.ReservedKey(key)
	default:
		res.Err = "unknown op: " + req.Op
	}
	return res
}

// getFixture lazily initializes the persistent ES256 token fixture shared
// by the jarm_* and sdjwt_* ops.
func getFixture() (*tokenFixture, error) {
	if fixture != nil {
		return fixture, nil
	}
	f, err := newFixture()
	if err != nil {
		return nil, fmt.Errorf("fixture: %w", err)
	}
	fixture = f
	return fixture, nil
}

func parseJSONStrings(b []byte) []string {
	if len(b) == 0 {
		return nil
	}
	var v []string
	if err := json.Unmarshal(b, &v); err != nil {
		return nil
	}
	return v
}

// normalizeCWTClaims converts the CBOR-decoded map[any]any claim set into
// a JSON-safe map[string]any (keys stringified via fmt; nested maps and
// slices recursed).
func normalizeCWTClaims(v any) any {
	switch t := v.(type) {
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[fmt.Sprintf("%v", k)] = normalizeCWTClaims(val)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = normalizeCWTClaims(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = normalizeCWTClaims(val)
		}
		return out
	default:
		return v
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
