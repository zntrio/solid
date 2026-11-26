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

package types

import (
	"slices"
)

// StringArray describes string array type
type StringArray []string

// Contains reports whether the list contains the value, comparing
// case-sensitively (unlike StringArray.Contains, which folds case for
// protocol identifiers like scope values; algorithm names require exact
// matching).
func Contains(list []string, value string) bool {
	for _, v := range list {
		if v == value {
			return true
		}
	}
	return false
}

// Contains checks if item is in collection. The comparison is exact:
// OAuth protocol tokens — scopes (RFC 6749 section 3.3: "scope tokens are
// case-sensitive"), grant types, response modes, audience URIs — are
// case-sensitive strings; a case-insensitive match would let a registered
// "Admin" satisfy a requested "admin" (or vice versa).
func (s StringArray) Contains(item string) bool {
	for _, v := range s {
		if item == v {
			return true
		}
	}

	return false
}

// AddIfNotContains add item if not already in collection
func (s *StringArray) AddIfNotContains(item string) {
	if s.Contains(item) {
		return
	}
	*s = append(*s, item)
}

// Remove deletes the first exact occurrence of item. Protocol tokens
// are case-sensitive (RFC 6749 section 3.3): like Contains and
// AddIfNotContains, Remove never matches a case-different entry.
func (s *StringArray) Remove(item string) {
	idx := -1
	for i, v := range *s {
		if item == v {
			idx = i
			break
		}
	}
	if idx < 0 {
		return
	}
	*s = append((*s)[:idx], (*s)[idx+1:]...)
}

// HasOneOf returns true when one of provided items is found in array.
func (s StringArray) HasOneOf(items ...string) bool {
	return slices.ContainsFunc(items, s.Contains)
}

// HasAll returns true when all of provided items is found in array.
func (s StringArray) HasAll(items ...string) bool {
	found := false

	for _, item := range items {
		found = s.Contains(item)
		if !found {
			break
		}
	}

	return found
}
