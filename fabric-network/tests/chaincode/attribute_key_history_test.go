package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/golang/protobuf/ptypes/timestamp"
	"github.com/hyperledger/fabric-chaincode-go/pkg/cid"
	"github.com/hyperledger/fabric-chaincode-go/shim"
	"github.com/hyperledger/fabric-contract-api-go/contractapi"
	"github.com/hyperledger/fabric-protos-go/ledger/queryresult"
)

type issuanceIdentity struct{ cid.ClientIdentity }

func (i *issuanceIdentity) GetID() (string, error)    { return "test-user-identity", nil }
func (i *issuanceIdentity) GetMSPID() (string, error) { return "Org1MSP", nil }

type issuanceStateIterator struct {
	entries []*queryresult.KV
	index   int
	fail    bool
	closed  bool
}

func (i *issuanceStateIterator) HasNext() bool { return i.index < len(i.entries) }
func (i *issuanceStateIterator) Close() error  { i.closed = true; return nil }
func (i *issuanceStateIterator) Next() (*queryresult.KV, error) {
	if i.fail && i.index == 1 {
		return nil, errors.New("iterator failed")
	}
	value := i.entries[i.index]
	i.index++
	return value, nil
}

type issuanceStub struct {
	shim.ChaincodeStubInterface
	state        map[string][]byte
	reads        map[string]bool
	writes       int
	txID         string
	rangeErr     error
	iteratorFail bool
	iterator     *issuanceStateIterator
}

func (s *issuanceStub) GetState(key string) ([]byte, error) {
	s.reads[key] = true
	return s.state[key], nil
}
func (s *issuanceStub) PutState(key string, value []byte) error {
	s.state[key] = value
	s.writes++
	return nil
}
func (s *issuanceStub) GetTxID() string { return s.txID }
func (s *issuanceStub) GetTxTimestamp() (*timestamp.Timestamp, error) {
	return &timestamp.Timestamp{Seconds: 1794981600}, nil
}
func (s *issuanceStub) GetStateByRange(start, end string) (shim.StateQueryIteratorInterface, error) {
	if s.rangeErr != nil {
		return nil, s.rangeErr
	}
	keys := []string{}
	for key := range s.state {
		if key >= start && key < end {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	s.iterator = &issuanceStateIterator{fail: s.iteratorFail}
	for _, key := range keys {
		s.iterator.entries = append(s.iterator.entries, &queryresult.KV{Key: key, Value: s.state[key]})
	}
	return s.iterator, nil
}

func issuanceFixture(t *testing.T) (*issuanceStub, *contractapi.TransactionContext) {
	t.Helper()
	stub := &issuanceStub{state: map[string][]byte{}, reads: map[string]bool{}, txID: strings.Repeat("1", 64)}
	binding, _ := json.Marshal(IdentityBinding{UserID: "USER_001", IdentityID: "test-user-identity", Status: activeStatus})
	stub.state[bindingKey("USER_001")] = binding
	setIssuanceAttributes(t, stub, strings.Repeat("4", 64), []string{strings.Repeat("d", 64)})
	ctx := new(contractapi.TransactionContext)
	ctx.SetStub(stub)
	ctx.SetClientIdentity(new(issuanceIdentity))
	return stub, ctx
}

func setIssuanceAttributes(t *testing.T, stub *issuanceStub, txID string, hashes []string) {
	t.Helper()
	value, err := json.Marshal(IdentityAttributes{UserID: "USER_001", AttributeHashes: hashes, TxID: txID})
	if err != nil {
		t.Fatal(err)
	}
	stub.state[identityAttributesPrefix+"USER_001"] = value
}

func registerTestPassport(t *testing.T, stub *issuanceStub, ctx *contractapi.TransactionContext, operation, passport, txID, attributeTx string, hashes []string) *PassportRecord {
	t.Helper()
	stub.txID = txID
	value, _ := json.Marshal(hashes)
	record, err := new(SmartContract).RegisterPassport(ctx, passport, "USER_001", operation, string(value), attributeTx)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func TestIssuanceWritesAuditAndReturnsAllOperations(t *testing.T) {
	stub, ctx := issuanceFixture(t)
	d, e := strings.Repeat("d", 64), strings.Repeat("e", 64)
	sets := [][]string{{d}, {d, e}, {e}}
	for index, operation := range []string{"ISSUE", "UPDATE", "REVOKE"} {
		attributeTx := strings.Repeat(string(rune('4'+index)), 64)
		setIssuanceAttributes(t, stub, attributeTx, sets[index])
		record := registerTestPassport(t, stub, ctx, operation, strings.Repeat(string(rune('a'+index)), 64), strings.Repeat(string(rune('1'+index)), 64), attributeTx, sets[index])
		if record.Version != uint64(index+1) || record.UserID != "USER_001" || record.Operation != operation || record.AttributeRegistrationTxID != attributeTx {
			t.Fatal("incorrect issuance metadata")
		}
		if !stub.reads[identityAttributesPrefix+"USER_001"] {
			t.Fatal("attribute version was not read for MVCC validation")
		}
		for _, key := range []string{passportOwnerKey(record.IdentityID, record.MSPID), passportHistoryKey(record.IdentityID, record.MSPID, record.Version), attributeKeyHistoryKey(record.UserID, record.Version)} {
			stored := new(PassportRecord)
			if json.Unmarshal(stub.state[key], stored) != nil || stored.TxID != record.TxID {
				t.Fatal("passport and audit not written together")
			}
		}
	}
	if stub.writes != 9 {
		t.Fatalf("expected three writes per issuance, got %d", stub.writes)
	}
	writes := stub.writes
	history, err := new(SmartContract).GetAttributeKeyHistory(ctx, "USER_001")
	if err != nil || len(history.Records) != 3 {
		t.Fatalf("history failed: %+v %v", history, err)
	}
	for index, record := range history.Records {
		if record.Version != uint64(index+1) || record.IsCurrent != (index == 2) || !sameAttributeHashes(record.AttributeHashes, sets[index]) {
			t.Fatalf("incorrect history: %+v", record)
		}
	}
	if stub.writes != writes || !stub.iterator.closed {
		t.Fatal("query wrote data or leaked iterator")
	}
	stub.state[bindingKey("USER_001")] = []byte(`{"userId":"USER_001","status":"INACTIVE"}`)
	if _, err := new(SmartContract).GetAttributeKeyHistory(ctx, "USER_001"); err != nil {
		t.Fatal("inactive user cannot read history", err)
	}
}

func TestPassportAcceptsMoreThanOneHundredAttributeHashes(t *testing.T) {
	stub, ctx := issuanceFixture(t)
	hashes := make([]string, 101)
	for index := range hashes {
		hashes[index] = fmt.Sprintf("%064x", index+1)
	}
	attributeTx := strings.Repeat("4", 64)
	setIssuanceAttributes(t, stub, attributeTx, hashes)
	record := registerTestPassport(t, stub, ctx, "ISSUE", strings.Repeat("a", 64),
		strings.Repeat("1", 64), attributeTx, hashes)
	if len(record.AttributeHashes) != 101 {
		t.Fatalf("expected 101 registered attributes, got %d", len(record.AttributeHashes))
	}
}

func TestIdentityAttributeRegistrationAcceptsMoreThanOneHundredHashes(t *testing.T) {
	stub := &issuanceStub{state: map[string][]byte{}, reads: map[string]bool{}, txID: strings.Repeat("1", 64)}
	ctx := new(contractapi.TransactionContext)
	ctx.SetStub(stub)
	hashes := make([]string, 101)
	for index := range hashes {
		hashes[index] = fmt.Sprintf("%064x", index+1)
	}
	value, err := json.Marshal(hashes)
	if err != nil {
		t.Fatal(err)
	}
	record, err := new(SmartContract).RegisterIdentityAttributes(ctx, "OPERATOR_001", "USER_001", string(value))
	if err != nil {
		t.Fatal(err)
	}
	if len(record.AttributeHashes) != 101 {
		t.Fatalf("expected 101 registered attributes, got %d", len(record.AttributeHashes))
	}
}

func TestIssuanceRejectsChangedAttributeVersionWithoutWrites(t *testing.T) {
	for _, changeHashes := range []bool{false, true} {
		stub, ctx := issuanceFixture(t)
		hashes := []string{strings.Repeat("d", 64)}
		attributeTx := strings.Repeat("4", 64)
		if changeHashes {
			hashes = []string{strings.Repeat("e", 64)}
		} else {
			attributeTx = strings.Repeat("5", 64)
		}
		value, _ := json.Marshal(hashes)
		_, err := new(SmartContract).RegisterPassport(ctx, strings.Repeat("a", 64), "USER_001", "ISSUE", string(value), attributeTx)
		if err == nil || !strings.Contains(err.Error(), "ATTRIBUTE_REGISTRATION_CHANGED") || stub.writes != 0 {
			t.Fatal("changed attribute snapshot was accepted")
		}
	}
}

func TestIssuanceIdempotenceDoesNotRewriteAudit(t *testing.T) {
	stub, ctx := issuanceFixture(t)
	hashes := []string{strings.Repeat("d", 64)}
	attributeTx := strings.Repeat("4", 64)
	first := registerTestPassport(t, stub, ctx, "ISSUE", strings.Repeat("a", 64), strings.Repeat("1", 64), attributeTx, hashes)
	again := registerTestPassport(t, stub, ctx, "ISSUE", first.PassportHash, strings.Repeat("2", 64), attributeTx, hashes)
	if stub.writes != 3 || again.TxID != first.TxID || again.Version != 1 {
		t.Fatal("same passport rewrote its audit")
	}
	_, err := new(SmartContract).RegisterPassport(ctx, first.PassportHash, "USER_001", "UPDATE", `["`+hashes[0]+`"]`, attributeTx)
	if err == nil || stub.writes != 3 {
		t.Fatal("same passport accepted different audit metadata")
	}
}

func TestIssuanceRejectsMalformedAuditInputs(t *testing.T) {
	for _, input := range [][3]string{{"OTHER", `["` + strings.Repeat("d", 64) + `"]`, strings.Repeat("4", 64)}, {"ISSUE", "[]", strings.Repeat("4", 64)}, {"ISSUE", `["` + strings.Repeat("d", 64) + `","` + strings.Repeat("d", 64) + `"]`, strings.Repeat("4", 64)}, {"ISSUE", `["` + strings.Repeat("d", 64) + `"]`, "bad"}} {
		stub, ctx := issuanceFixture(t)
		if _, err := new(SmartContract).RegisterPassport(ctx, strings.Repeat("a", 64), "USER_001", input[0], input[1], input[2]); err == nil || stub.writes != 0 {
			t.Fatal("invalid audit input accepted")
		}
	}
}

func TestKeyHistoryEmptyAndFailuresAreDistinct(t *testing.T) {
	stub, ctx := issuanceFixture(t)
	result, err := new(SmartContract).GetAttributeKeyHistory(ctx, "UNKNOWN")
	if err != nil || result.Records == nil || len(result.Records) != 0 {
		t.Fatal("missing history was not an empty array")
	}
	stub.rangeErr = errors.New("database unavailable")
	if result, err := new(SmartContract).GetAttributeKeyHistory(ctx, "USER_001"); err == nil || result != nil {
		t.Fatal("database failure returned empty history")
	}
}

func TestKeyHistoryRejectsGapsCorruptionAndPartialResults(t *testing.T) {
	for _, kind := range []string{"gap", "wrong user", "wrong current", "iterator"} {
		t.Run(kind, func(t *testing.T) {
			stub, ctx := issuanceFixture(t)
			hashes := []string{strings.Repeat("d", 64)}
			for index := 0; index < 2; index++ {
				registerTestPassport(t, stub, ctx, "ISSUE", strings.Repeat(string(rune('a'+index)), 64), strings.Repeat(string(rune('1'+index)), 64), strings.Repeat("4", 64), hashes)
			}
			switch kind {
			case "gap":
				delete(stub.state, attributeKeyHistoryKey("USER_001", 1))
			case "wrong user":
				stub.state[attributeKeyHistoryKey("USER_001", 2)] = []byte(`{"userId":"OTHER"}`)
			case "wrong current":
				current := new(PassportRecord)
				key := passportOwnerKey("test-user-identity", "Org1MSP")
				json.Unmarshal(stub.state[key], current)
				current.PassportHash = strings.Repeat("f", 64)
				stub.state[key], _ = json.Marshal(current)
			case "iterator":
				stub.iteratorFail = true
			}
			if result, err := new(SmartContract).GetAttributeKeyHistory(ctx, "USER_001"); err == nil || result != nil {
				t.Fatal("invalid or partial history returned")
			}
			if !stub.iterator.closed {
				t.Fatal("history iterator leaked")
			}
		})
	}
}
