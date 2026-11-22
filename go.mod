// Copyright Gen Digital Inc. All Rights Reserved.
//
// SPDX-License-Identifier: Apache-2.0

module github.com/trustbloc/kms-go

go 1.26.10

require (
	github.com/bluele/gcache v0.0.2
	github.com/btcsuite/btcd/address/v2 v2.0.1
	github.com/btcsuite/btcd/btcec/v2 v2.5.1
	github.com/go-jose/go-jose/v4 v4.1.9
	github.com/golang/mock v1.6.0
	github.com/stretchr/testify v1.12.1
	github.com/teserakt-io/golang-ed25519 v0.0.0-20210104091850-3888c087a4c8
	github.com/tink-crypto/tink-go/v2 v2.9.0
	github.com/trustbloc/bbs-signature-go v1.0.4
	golang.org/x/crypto v0.59.0
	google.golang.org/protobuf v1.36.12
)

require (
	github.com/IBM/mathlib v0.3.2 // indirect
	github.com/bits-and-blooms/bitset v1.30.0 // indirect
	github.com/consensys/gnark-crypto v0.22.0 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.1 // indirect
	github.com/hyperledger/fabric-amcl v0.0.0-20230602173724-9e02669dceb2 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace github.com/trustbloc/bbs-signature-go => github.com/perher/bbs-signature-go v1.1.0
