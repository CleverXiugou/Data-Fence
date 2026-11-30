package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang/protobuf/ptypes/timestamp"
	"github.com/hyperledger/fabric-chaincode-go/shim"
	"github.com/hyperledger/fabric-contract-api-go/contractapi"
	"github.com/hyperledger/fabric-protos-go/ledger/queryresult"
)

type attributesHistoryIterator struct {
	entries []*queryresult.KeyModification
	index   int
	nextErr error
	closed  bool
}

func (i *attributesHistoryIterator) HasNext() bool { return i.index < len(i.entries) }
func (i *attributesHistoryIterator) Close() error  { i.closed = true; return nil }
func (i *attributesHistoryIterator) Next() (*queryresult.KeyModification, error) {
	if i.nextErr != nil && i.index == 1 {
		return nil, i.nextErr
	}
	entry := i.entries[i.index]
	i.index++
	return entry, nil
}

type attributesHistoryStub struct {
	shim.ChaincodeStubInterface
	iterator *attributesHistoryIterator
	err      error
	key      string
}

func (s *attributesHistoryStub) GetHistoryForKey(key string) (shim.HistoryQueryIteratorInterface, error) {
	s.key = key
	return s.iterator, s.err
}

func historyEntry(t *testing.T, txID, updatedAt, hash string) *queryresult.KeyModification {
	t.Helper()
	value, err := json.Marshal(IdentityAttributes{
		UserID: "USER_001", OperatorUserID: "manager_01", AttributeHashes: []string{hash},
		UpdatedAt: updatedAt, TxID: txID,
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := time.Parse(time.RFC3339, updatedAt)
	if err != nil {
		t.Fatal(err)
	}
	return &queryresult.KeyModification{
		TxId: txID, Value: value, Timestamp: &timestamp.Timestamp{Seconds: parsed.Unix()},
	}
}

func historyContext(stub *attributesHistoryStub) *contractapi.TransactionContext {
	ctx := new(contractapi.TransactionContext)
	ctx.SetStub(stub)
	return ctx
}

func TestAttributesHistoryOrdersTransactionsAndKeepsRepeatedSets(t *testing.T) {
	a, b, c := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	iterator := &attributesHistoryIterator{entries: []*queryresult.KeyModification{
		historyEntry(t, c, "2026-11-18T06:00:02Z", b),
		historyEntry(t, b, "2026-11-18T06:00:01Z", b),
		historyEntry(t, a, "2026-11-18T06:00:01Z", a),
	}}
	stub := &attributesHistoryStub{iterator: iterator}
	records, err := new(SmartContract).GetIdentityAttributesHistory(historyContext(stub), "USER_001")
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 3 || records[0].TxID != a || records[1].TxID != b || records[2].TxID != c {
		t.Fatalf("history order or repeated registration lost: %+v", records)
	}
	if stub.key != identityAttributesPrefix+"USER_001" || !iterator.closed {
		t.Fatal("wrong history key or unclosed iterator")
	}
}

func TestAttributesHistorySortsTimeBeforeLedgerTieBreak(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	iterator := &attributesHistoryIterator{entries: []*queryresult.KeyModification{
		historyEntry(t, b, "2026-11-18T06:00:01Z", b),
		historyEntry(t, a, "2026-11-18T06:00:02Z", a),
	}}
	records, err := new(SmartContract).GetIdentityAttributesHistory(historyContext(&attributesHistoryStub{iterator: iterator}), "USER_001")
	if err != nil || len(records) != 2 || records[0].TxID != b {
		t.Fatalf("timestamps were not ordered: %+v, %v", records, err)
	}
}

func TestAttributesHistoryEmptyIsArrayAndDeletesAreNotRegistrations(t *testing.T) {
	for _, entries := range [][]*queryresult.KeyModification{nil, {{IsDelete: true}}} {
		iterator := &attributesHistoryIterator{entries: entries}
		records, err := new(SmartContract).GetIdentityAttributesHistory(historyContext(&attributesHistoryStub{iterator: iterator}), "USER_001")
		if err != nil || records == nil || len(records) != 0 || !iterator.closed {
			t.Fatalf("expected an empty history array, got %+v, %v", records, err)
		}
	}
}

func TestAttributesHistoryFailsRatherThanReturningPartialRecords(t *testing.T) {
	valid := historyEntry(t, strings.Repeat("a", 64), "2026-11-18T06:00:01Z", strings.Repeat("a", 64))
	for name, change := range map[string]func(*queryresult.KeyModification){
		"invalid JSON":      func(entry *queryresult.KeyModification) { entry.Value = []byte("not json") },
		"wrong transaction": func(entry *queryresult.KeyModification) { entry.TxId = "wrong" },
		"missing timestamp": func(entry *queryresult.KeyModification) { entry.Timestamp = nil },
		"wrong timestamp":   func(entry *queryresult.KeyModification) { entry.Timestamp = &timestamp.Timestamp{Seconds: 1} },
		"wrong target":      func(entry *queryresult.KeyModification) { entry.Value = []byte(`{"userId":"OTHER"}`) },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := *valid
			change(&invalid)
			iterator := &attributesHistoryIterator{entries: []*queryresult.KeyModification{valid, &invalid}}
			records, err := new(SmartContract).GetIdentityAttributesHistory(historyContext(&attributesHistoryStub{iterator: iterator}), "USER_001")
			if err == nil || records != nil || !iterator.closed {
				t.Fatalf("partial or invalid history returned: %+v, %v", records, err)
			}
		})
	}
	iterator := &attributesHistoryIterator{entries: []*queryresult.KeyModification{valid, valid}, nextErr: errors.New("iterator failed")}
	records, err := new(SmartContract).GetIdentityAttributesHistory(historyContext(&attributesHistoryStub{iterator: iterator}), "USER_001")
	if err == nil || records != nil || !iterator.closed {
		t.Fatal("iterator failure returned partial history")
	}
}

func TestAttributesHistoryRejectsInvalidRequestsAndDatabaseErrors(t *testing.T) {
	for _, userID := range []string{"", "USER-001", strings.Repeat("a", 129)} {
		stub := &attributesHistoryStub{}
		if _, err := new(SmartContract).GetIdentityAttributesHistory(historyContext(stub), userID); err == nil || stub.key != "" {
			t.Fatal("invalid userId reached the history database")
		}
	}
	stub := &attributesHistoryStub{err: errors.New("history database disabled")}
	if records, err := new(SmartContract).GetIdentityAttributesHistory(historyContext(stub), "USER_001"); err == nil || records != nil {
		t.Fatal("database failure was treated as an empty history")
	}
}

func TestContractSchemaIncludesAttributesHistory(t *testing.T) {
	if _, err := contractapi.NewChaincode(new(SmartContract)); err != nil {
		t.Fatal(err)
	}
}
