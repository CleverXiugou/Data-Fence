package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/hyperledger/fabric-chaincode-go/shim"
	"github.com/hyperledger/fabric-contract-api-go/contractapi"
)

const (
	identityBindingPrefix       = "IDENTITY_BINDING::"
	dataRecordPrefix            = "DATA_RECORD::"
	accessRecordPrefix          = "ACCESS_RECORD::"
	accessRecordIndexObjectType = "ACCESS_RECORD_INDEX"
	passportCurrentPrefix       = "PASSPORT_CURRENT::"
	passportHistoryPrefix       = "PASSPORT_HISTORY::"
	attributeKeyHistoryPrefix   = "ATTRIBUTE_KEY_HISTORY::"
	activeStatus                = "ACTIVE"
	inactiveStatus              = "INACTIVE"
	identityStatusRecordPrefix  = "IDENTITY_STATUS_RECORD::"
	identityAttributesPrefix    = "IDENTITY_ATTRIBUTES::"
)

var (
	userIDPattern           = regexp.MustCompile("^[A-Za-z0-9_]+$")
	passportHashPattern     = regexp.MustCompile("^[0-9a-fA-F]{64}$")
	sha256CommitmentPattern = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
)

type SmartContract struct {
	contractapi.Contract
}

type IdentityBinding struct {
	UserID     string `json:"userId"`
	DID        string `json:"did"`
	IdentityID string `json:"identityId"`
	Status     string `json:"status"`
	BoundAt    string `json:"boundAt"`
}

func validateUserID(userID string) error {
	if !userIDPattern.MatchString(userID) {
		return fmt.Errorf("userId must contain only letters, digits, and underscore")
	}
	return nil
}

func bindingKey(userID string) string {
	return identityBindingPrefix + userID
}

const bindingOwnersReadyKey = "IDENTITY_OWNERS_READY"

func identityOwnerKey(kind, value string) string {
	digest := sha256.Sum256([]byte(value))
	return "IDENTITY_OWNER::" + kind + "::" + hex.EncodeToString(digest[:])
}

// Reverse indexes provide MVCC protection when two users bind the same identity.
// Upgrade an older ledger once, without changing its existing bindings.
func prepareBindingOwners(ctx contractapi.TransactionContextInterface, did, identityID string) (map[string]string, error) {
	ready, err := ctx.GetStub().GetState(bindingOwnersReadyKey)
	if err != nil {
		return nil, fmt.Errorf("failed to read identity indexes: %w", err)
	}
	owners := map[string]string{}
	if ready == nil {
		iterator, err := ctx.GetStub().GetStateByRange(identityBindingPrefix, identityBindingPrefix+"\uffff")
		if err != nil {
			return nil, fmt.Errorf("failed to scan identity bindings: %w", err)
		}
		defer iterator.Close()
		for iterator.HasNext() {
			item, err := iterator.Next()
			if err != nil {
				return nil, err
			}
			var binding IdentityBinding
			if err := json.Unmarshal(item.Value, &binding); err != nil {
				return nil, err
			}
			for _, entry := range []struct{ kind, value string }{{"DID", binding.DID}, {"CERTIFICATE", binding.IdentityID}} {
				kind, value := entry.kind, entry.value
				if value == "" {
					continue
				}
				key := identityOwnerKey(kind, value)
				if owner, exists := owners[key]; exists && owner != binding.UserID {
					return nil, fmt.Errorf("legacy identity bindings violate uniqueness")
				}
				owners[key] = binding.UserID
			}
		}
	}
	for _, entry := range []struct{ kind, value string }{{"DID", did}, {"CERTIFICATE", identityID}} {
		kind, value := entry.kind, entry.value
		key := identityOwnerKey(kind, value)
		owner := owners[key]
		if ready != nil {
			stored, err := ctx.GetStub().GetState(key)
			if err != nil {
				return nil, err
			}
			owner = string(stored)
		}
		if owner != "" {
			return nil, fmt.Errorf("%s already bound to userId %s", kind, owner)
		}
	}
	if ready != nil {
		return nil, nil
	}
	return owners, nil
}

func (s *SmartContract) BindIdentity(ctx contractapi.TransactionContextInterface, userID string, did string) error {
	if err := validateUserID(userID); err != nil {
		return err
	}
	if !strings.HasPrefix(did, "did:key:") {
		return fmt.Errorf("only did:key is supported")
	}

	key := bindingKey(userID)
	existing, err := ctx.GetStub().GetState(key)
	if err != nil {
		return fmt.Errorf("failed to read identity binding: %w", err)
	}
	if existing != nil {
		return fmt.Errorf("identity already bound for userId %s", userID)
	}

	identityID, err := ctx.GetClientIdentity().GetID()
	if err != nil {
		return fmt.Errorf("failed to resolve transaction identity: %w", err)
	}
	owners, err := prepareBindingOwners(ctx, did, identityID)
	if err != nil {
		return err
	}

	txTimestamp, err := ctx.GetStub().GetTxTimestamp()
	if err != nil {
		return fmt.Errorf("failed to resolve transaction timestamp: %w", err)
	}
	boundAt := time.Unix(txTimestamp.Seconds, int64(txTimestamp.Nanos)).UTC().Format(time.RFC3339)

	binding := IdentityBinding{UserID: userID, DID: did, IdentityID: identityID, Status: activeStatus, BoundAt: boundAt}
	payload, err := json.Marshal(binding)
	if err != nil {
		return fmt.Errorf("failed to serialize identity binding: %w", err)
	}
	ownerKeys := make([]string, 0, len(owners))
	for ownerKey := range owners {
		ownerKeys = append(ownerKeys, ownerKey)
	}
	sort.Strings(ownerKeys)
	for _, ownerKey := range ownerKeys {
		owner := owners[ownerKey]
		if err := ctx.GetStub().PutState(ownerKey, []byte(owner)); err != nil {
			return err
		}
	}
	if owners != nil {
		if err := ctx.GetStub().PutState(bindingOwnersReadyKey, []byte("1")); err != nil {
			return err
		}
	}
	for _, entry := range []struct{ kind, value string }{{"DID", did}, {"CERTIFICATE", identityID}} {
		kind, value := entry.kind, entry.value
		if err := ctx.GetStub().PutState(identityOwnerKey(kind, value), []byte(userID)); err != nil {
			return err
		}
	}
	if err := ctx.GetStub().PutState(key, payload); err != nil {
		return fmt.Errorf("failed to store identity binding: %w", err)
	}
	return nil
}

func (s *SmartContract) GetIdentityBinding(ctx contractapi.TransactionContextInterface, userID string) (*IdentityBinding, error) {
	if err := validateUserID(userID); err != nil {
		return nil, err
	}
	payload, err := ctx.GetStub().GetState(bindingKey(userID))
	if err != nil {
		return nil, fmt.Errorf("failed to read identity binding: %w", err)
	}
	if payload == nil {
		return nil, fmt.Errorf("identity binding not found for userId %s", userID)
	}
	var binding IdentityBinding
	if err := json.Unmarshal(payload, &binding); err != nil {
		return nil, fmt.Errorf("failed to deserialize identity binding: %w", err)
	}
	return &binding, nil
}

type IdentityAttributes struct {
	UserID          string   `json:"userId"`
	OperatorUserID  string   `json:"operatorUserId"`
	AttributeHashes []string `json:"attributeHashes"`
	UpdatedAt       string   `json:"updatedAt"`
	TxID            string   `json:"txId"`
}

func (s *SmartContract) RegisterIdentityAttributes(ctx contractapi.TransactionContextInterface, operatorUserID string, userID string, hashesJSON string) (*IdentityAttributes, error) {
	if err := validateUserID(operatorUserID); err != nil {
		return nil, fmt.Errorf("invalid operator userId")
	}
	if err := validateUserID(userID); err != nil {
		return nil, fmt.Errorf("invalid target userId")
	}
	var hashes []string
	if err := json.Unmarshal([]byte(hashesJSON), &hashes); err != nil || len(hashes) == 0 {
		return nil, fmt.Errorf("attribute hashes must be a non-empty array")
	}
	seen := make(map[string]bool, len(hashes))
	for _, hash := range hashes {
		if !passportHashPattern.MatchString(hash) || seen[strings.ToLower(hash)] {
			return nil, fmt.Errorf("attribute hashes must be unique 64-character hexadecimal values")
		}
		seen[strings.ToLower(hash)] = true
	}
	for index := range hashes {
		hashes[index] = strings.ToLower(hashes[index])
	}
	sort.Strings(hashes)
	txTimestamp, err := ctx.GetStub().GetTxTimestamp()
	if err != nil {
		return nil, fmt.Errorf("failed to resolve transaction timestamp: %w", err)
	}
	record := IdentityAttributes{
		UserID: userID, OperatorUserID: operatorUserID, AttributeHashes: hashes,
		UpdatedAt: time.Unix(txTimestamp.Seconds, int64(txTimestamp.Nanos)).UTC().Format(time.RFC3339),
		TxID:      ctx.GetStub().GetTxID(),
	}
	payload, err := json.Marshal(record)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize identity attributes: %w", err)
	}
	if err := ctx.GetStub().PutState(identityAttributesPrefix+userID, payload); err != nil {
		return nil, fmt.Errorf("failed to store identity attributes: %w", err)
	}
	return &record, nil
}

func (s *SmartContract) GetIdentityAttributes(ctx contractapi.TransactionContextInterface, userID string) (*IdentityAttributes, error) {
	if err := validateUserID(userID); err != nil {
		return nil, err
	}
	payload, err := ctx.GetStub().GetState(identityAttributesPrefix + userID)
	if err != nil {
		return nil, fmt.Errorf("failed to read identity attributes: %w", err)
	}
	if payload == nil {
		return nil, fmt.Errorf("identity attributes not found for userId %s", userID)
	}
	var record IdentityAttributes
	if err := json.Unmarshal(payload, &record); err != nil {
		return nil, fmt.Errorf("failed to deserialize identity attributes: %w", err)
	}
	return &record, nil
}

func (s *SmartContract) GetIdentityAttributesHistory(ctx contractapi.TransactionContextInterface, userID string) ([]*IdentityAttributes, error) {
	if err := validateUserID(userID); err != nil {
		return nil, err
	}
	if len(userID) > 128 {
		return nil, fmt.Errorf("userId must be at most 128 characters")
	}
	iterator, err := ctx.GetStub().GetHistoryForKey(identityAttributesPrefix + userID)
	if err != nil {
		return nil, fmt.Errorf("failed to query identity attributes history: %w", err)
	}
	defer iterator.Close()

	records := make([]*IdentityAttributes, 0)
	for iterator.HasNext() {
		modification, err := iterator.Next()
		if err != nil {
			return nil, fmt.Errorf("failed to read identity attributes history: %w", err)
		}
		if modification == nil {
			return nil, fmt.Errorf("identity attributes history entry is missing")
		}
		if modification.IsDelete {
			continue
		}
		var record IdentityAttributes
		if err := json.Unmarshal(modification.Value, &record); err != nil {
			return nil, fmt.Errorf("failed to deserialize identity attributes history: %w", err)
		}
		if modification.Timestamp == nil || record.UserID != userID || record.TxID == "" || record.TxID != modification.TxId {
			return nil, fmt.Errorf("identity attributes history entry does not match its transaction")
		}
		transactionTime := time.Unix(modification.Timestamp.Seconds, int64(modification.Timestamp.Nanos)).UTC().Format(time.RFC3339)
		if record.UpdatedAt != transactionTime {
			return nil, fmt.Errorf("identity attributes history timestamp does not match its transaction")
		}
		records = append(records, &record)
	}
	// Fabric 2.x returns newest first. Restore ledger order before the stable
	// time sort so records sharing a timestamp retain their ledger order.
	for left, right := 0, len(records)-1; left < right; left, right = left+1, right-1 {
		records[left], records[right] = records[right], records[left]
	}
	sort.SliceStable(records, func(i, j int) bool {
		return records[i].UpdatedAt < records[j].UpdatedAt
	})
	return records, nil
}

type PassportRecord struct {
	IdentityID                string   `json:"identityId"`
	MSPID                     string   `json:"mspId"`
	PassportHash              string   `json:"passportHash"`
	Version                   uint64   `json:"version"`
	Status                    string   `json:"status"`
	UpdatedAt                 string   `json:"updatedAt"`
	UserID                    string   `json:"userId"`
	Operation                 string   `json:"operation"`
	AttributeHashes           []string `json:"attributeHashes"`
	AttributeRegistrationTxID string   `json:"attributeRegistrationTxId"`
	TxID                      string   `json:"txId"`
}

type AttributeKeyHistoryRecord struct {
	Operation                 string   `json:"operation"`
	Version                   uint64   `json:"version"`
	PassportHash              string   `json:"passportHash"`
	AttributeHashes           []string `json:"attributeHashes"`
	AttributeRegistrationTxID string   `json:"attributeRegistrationTxId"`
	IssuedAt                  string   `json:"issuedAt"`
	TxID                      string   `json:"txId"`
	IsCurrent                 bool     `json:"isCurrent"`
}

type AttributeKeyHistoryResult struct {
	UserID  string                       `json:"userId"`
	Records []*AttributeKeyHistoryRecord `json:"records"`
}

func sameAttributeHashes(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func validIssuanceOperation(operation string) bool {
	return operation == "ISSUE" || operation == "UPDATE" || operation == "REVOKE"
}

func attributeKeyHistoryKey(userID string, version uint64) string {
	return attributeKeyHistoryPrefix + userID + "::" + fmt.Sprintf("%020d", version)
}

func validatePassportHash(passportHash string) error {
	if !passportHashPattern.MatchString(passportHash) {
		return fmt.Errorf("passportHash must be a 64-character hexadecimal SHA-256 digest")
	}
	return nil
}

func callerIdentity(ctx contractapi.TransactionContextInterface) (string, string, error) {
	identityID, err := ctx.GetClientIdentity().GetID()
	if err != nil {
		return "", "", fmt.Errorf("failed to resolve transaction identity: %w", err)
	}
	mspID, err := ctx.GetClientIdentity().GetMSPID()
	if err != nil {
		return "", "", fmt.Errorf("failed to resolve transaction MSP: %w", err)
	}
	if strings.TrimSpace(identityID) == "" || strings.TrimSpace(mspID) == "" {
		return "", "", fmt.Errorf("transaction identity is incomplete")
	}
	return identityID, mspID, nil
}

func passportOwnerKey(identityID string, mspID string) string {
	ownerDigest := sha256.Sum256([]byte(mspID + "::" + identityID))
	return passportCurrentPrefix + hex.EncodeToString(ownerDigest[:])
}

func passportHistoryKey(identityID string, mspID string, version uint64) string {
	ownerDigest := sha256.Sum256([]byte(mspID + "::" + identityID))
	return passportHistoryPrefix + hex.EncodeToString(ownerDigest[:]) + "::" + fmt.Sprintf("%020d", version)
}

func (s *SmartContract) RegisterPassport(
	ctx contractapi.TransactionContextInterface,
	passportHash string,
	userID string,
	operation string,
	attributeHashesJSON string,
	attributeRegistrationTxID string,
) (*PassportRecord, error) {
	if _, err := s.activeCallerBinding(ctx, userID); err != nil {
		return nil, err
	}
	if err := validatePassportHash(passportHash); err != nil {
		return nil, err
	}
	passportHash = strings.ToLower(passportHash)
	if !validIssuanceOperation(operation) || !passportHashPattern.MatchString(attributeRegistrationTxID) {
		return nil, fmt.Errorf("invalid issuance operation or attribute registration transaction")
	}
	var attributeHashes []string
	if err := json.Unmarshal([]byte(attributeHashesJSON), &attributeHashes); err != nil || len(attributeHashes) == 0 {
		return nil, fmt.Errorf("attribute hashes must be a non-empty array")
	}
	for i, hash := range attributeHashes {
		if !passportHashPattern.MatchString(hash) || hash != strings.ToLower(hash) || (i > 0 && attributeHashes[i-1] >= hash) {
			return nil, fmt.Errorf("attribute hashes must be sorted unique lowercase SHA-256 digests")
		}
	}
	registered, err := s.GetIdentityAttributes(ctx, userID)
	if err != nil {
		return nil, err
	}
	// Reading this state also makes a later concurrent attribute update fail
	// Fabric's MVCC validation before this passport can be committed.
	if registered.TxID != attributeRegistrationTxID || !sameAttributeHashes(registered.AttributeHashes, attributeHashes) {
		return nil, fmt.Errorf("ATTRIBUTE_REGISTRATION_CHANGED: attributes changed before passport registration")
	}

	identityID, mspID, err := callerIdentity(ctx)
	if err != nil {
		return nil, err
	}

	currentKey := passportOwnerKey(identityID, mspID)
	currentPayload, err := ctx.GetStub().GetState(currentKey)
	if err != nil {
		return nil, fmt.Errorf("failed to read current passport: %w", err)
	}

	version := uint64(1)
	if currentPayload != nil {
		var current PassportRecord
		if err := json.Unmarshal(currentPayload, &current); err != nil {
			return nil, fmt.Errorf("failed to deserialize current passport: %w", err)
		}
		if current.UserID != userID || current.IdentityID != identityID || current.MSPID != mspID || current.Version == 0 || current.Version == ^uint64(0) {
			return nil, fmt.Errorf("current passport does not contain valid issuance audit metadata")
		}
		if current.PassportHash == passportHash && current.Status == activeStatus {
			if current.Operation != operation || current.AttributeRegistrationTxID != attributeRegistrationTxID || !sameAttributeHashes(current.AttributeHashes, attributeHashes) {
				return nil, fmt.Errorf("passport hash is already registered for a different issuance")
			}
			return &current, nil
		}
		version = current.Version + 1
	}

	txTimestamp, err := ctx.GetStub().GetTxTimestamp()
	if err != nil {
		return nil, fmt.Errorf("failed to resolve transaction timestamp: %w", err)
	}
	updatedAt := time.Unix(txTimestamp.Seconds, int64(txTimestamp.Nanos)).UTC().Format(time.RFC3339)

	record := PassportRecord{
		IdentityID:                identityID,
		MSPID:                     mspID,
		PassportHash:              passportHash,
		Version:                   version,
		Status:                    activeStatus,
		UpdatedAt:                 updatedAt,
		UserID:                    userID,
		Operation:                 operation,
		AttributeHashes:           attributeHashes,
		AttributeRegistrationTxID: attributeRegistrationTxID,
		TxID:                      ctx.GetStub().GetTxID(),
	}
	auditKey := attributeKeyHistoryKey(userID, version)
	existingAudit, err := ctx.GetStub().GetState(auditKey)
	if err != nil {
		return nil, fmt.Errorf("failed to read issuance audit: %w", err)
	}
	if existingAudit != nil {
		return nil, fmt.Errorf("issuance audit version already exists")
	}
	payload, err := json.Marshal(record)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize passport: %w", err)
	}
	if err := ctx.GetStub().PutState(currentKey, payload); err != nil {
		return nil, fmt.Errorf("failed to store current passport: %w", err)
	}
	if err := ctx.GetStub().PutState(passportHistoryKey(identityID, mspID, version), payload); err != nil {
		return nil, fmt.Errorf("failed to store passport history: %w", err)
	}
	if err := ctx.GetStub().PutState(auditKey, payload); err != nil {
		return nil, fmt.Errorf("failed to store issuance audit: %w", err)
	}
	return &record, nil
}

func (s *SmartContract) GetCurrentPassport(ctx contractapi.TransactionContextInterface) (*PassportRecord, error) {
	identityID, mspID, err := callerIdentity(ctx)
	if err != nil {
		return nil, err
	}
	payload, err := ctx.GetStub().GetState(passportOwnerKey(identityID, mspID))
	if err != nil {
		return nil, fmt.Errorf("failed to read current passport: %w", err)
	}
	if payload == nil {
		return nil, fmt.Errorf("current passport not found")
	}
	var record PassportRecord
	if err := json.Unmarshal(payload, &record); err != nil {
		return nil, fmt.Errorf("failed to deserialize current passport: %w", err)
	}
	return &record, nil
}

func (s *SmartContract) GetAttributeKeyHistory(ctx contractapi.TransactionContextInterface, userID string) (*AttributeKeyHistoryResult, error) {
	if err := validateUserID(userID); err != nil {
		return nil, err
	}
	if len(userID) > 128 {
		return nil, fmt.Errorf("userId must be at most 128 characters")
	}
	prefix := attributeKeyHistoryPrefix + userID + "::"
	iterator, err := ctx.GetStub().GetStateByRange(prefix, prefix+"\uffff")
	if err != nil {
		return nil, fmt.Errorf("failed to query attribute key history: %w", err)
	}
	defer iterator.Close()
	result := &AttributeKeyHistoryResult{UserID: userID, Records: make([]*AttributeKeyHistoryRecord, 0)}
	var current *PassportRecord
	for iterator.HasNext() {
		item, err := iterator.Next()
		if err != nil {
			return nil, fmt.Errorf("failed to read attribute key history: %w", err)
		}
		var record PassportRecord
		if err := json.Unmarshal(item.Value, &record); err != nil {
			return nil, fmt.Errorf("invalid attribute key history: %w", err)
		}
		if record.UserID != userID || record.Version != uint64(len(result.Records))+1 || item.Key != attributeKeyHistoryKey(userID, record.Version) || !validIssuanceOperation(record.Operation) || record.IdentityID == "" || record.MSPID == "" {
			return nil, fmt.Errorf("attribute key history contains invalid or missing versions")
		}
		if current == nil {
			payload, err := ctx.GetStub().GetState(passportOwnerKey(record.IdentityID, record.MSPID))
			if err != nil {
				return nil, fmt.Errorf("failed to read current passport: %w", err)
			}
			current = new(PassportRecord)
			if err := json.Unmarshal(payload, current); err != nil {
				return nil, fmt.Errorf("invalid current passport: %w", err)
			}
		}
		if current.UserID != userID || current.IdentityID != record.IdentityID || current.MSPID != record.MSPID || record.Version > current.Version {
			return nil, fmt.Errorf("attribute key history does not match current passport")
		}
		isCurrent := record.Version == current.Version
		if isCurrent && (record.PassportHash != current.PassportHash || record.TxID != current.TxID) {
			return nil, fmt.Errorf("current passport does not match issuance audit")
		}
		result.Records = append(result.Records, &AttributeKeyHistoryRecord{
			Operation: record.Operation, Version: record.Version, PassportHash: record.PassportHash,
			AttributeHashes: record.AttributeHashes, AttributeRegistrationTxID: record.AttributeRegistrationTxID,
			IssuedAt: record.UpdatedAt, TxID: record.TxID, IsCurrent: isCurrent,
		})
	}
	if current != nil && (uint64(len(result.Records)) != current.Version || !result.Records[len(result.Records)-1].IsCurrent) {
		return nil, fmt.Errorf("attribute key history is incomplete")
	}
	return result, nil
}

type DataRecord struct {
	DataID                 string                    `json:"dataId"`
	UploaderUserID         string                    `json:"uploaderUserId"`
	UploaderFabricIdentity string                    `json:"uploaderFabricIdentity"`
	StorageURL             string                    `json:"storageUrl"`
	PlainHash              string                    `json:"plainHash"`
	CipherHash             string                    `json:"cipherHash"`
	Timestamp              string                    `json:"timestamp"`
	HybridCT               *HybridCiphertextMetadata `json:"hybridCt,omitempty"`
}

type HybridCiphertextMetadata struct {
	KeyCT      KeyCiphertext `json:"key_ct"`
	KeyCTHash  string        `json:"key_ct_hash"`
	DataCTAddr string        `json:"data_ct_addr"`
	DataCTHash string        `json:"data_ct_hash"`
}

type CiphertextElement struct {
	Group    string `json:"group"`
	Encoding string `json:"encoding"`
	Value    string `json:"value"`
}

type KeyCiphertext struct {
	PolicyName string                       `json:"policy_name"`
	C0         CiphertextElement            `json:"C0"`
	C1         map[string]CiphertextElement `json:"C1"`
	C2         map[string]CiphertextElement `json:"C2"`
	C3         map[string]CiphertextElement `json:"C3"`
	C4         map[string]CiphertextElement `json:"C4"`
}

func hybridCipherHash(hybrid *HybridCiphertextMetadata) (string, error) {
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	keyCTJSON, err := json.Marshal(hybrid.KeyCT)
	if err != nil {
		return "", err
	}
	var canonicalKeyCT map[string]interface{}
	if err := json.Unmarshal(keyCTJSON, &canonicalKeyCT); err != nil {
		return "", err
	}
	canonical := map[string]interface{}{
		"key_ct": canonicalKeyCT, "key_ct_hash": hybrid.KeyCTHash,
		"data_ct_addr": hybrid.DataCTAddr, "data_ct_hash": hybrid.DataCTHash,
	}
	if err := encoder.Encode(canonical); err != nil {
		return "", err
	}
	payload := bytes.TrimSuffix(encoded.Bytes(), []byte("\n"))
	digest := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

func (s *SmartContract) RegisterData(
	ctx contractapi.TransactionContextInterface,
	dataID string,
	uploaderUserID string,
	uploaderFabricIdentity string,
	storageURL string,
	plainHash string,
	cipherHash string,
	timestamp string,
	hybridCTJSON string,
) error {
	if err := validateUserID(uploaderUserID); err != nil {
		return err
	}
	for name, value := range map[string]string{
		"dataId":                 dataID,
		"uploaderFabricIdentity": uploaderFabricIdentity,
		"storageUrl":             storageURL,
		"plainHash":              plainHash,
		"cipherHash":             cipherHash,
		"timestamp":              timestamp,
	} {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("%s is required", name)
		}
	}
	var hybridCT *HybridCiphertextMetadata
	if strings.TrimSpace(hybridCTJSON) != "" && strings.TrimSpace(hybridCTJSON) != "null" {
		var parsed HybridCiphertextMetadata
		if err := json.Unmarshal([]byte(hybridCTJSON), &parsed); err != nil {
			return fmt.Errorf("hybridCt is invalid JSON: %w", err)
		}
		if strings.TrimSpace(parsed.KeyCT.PolicyName) == "" || parsed.KeyCT.C0.Group == "" ||
			parsed.KeyCT.C0.Encoding == "" || parsed.KeyCT.C0.Value == "" || len(parsed.KeyCT.C1) == 0 ||
			len(parsed.KeyCT.C2) == 0 || len(parsed.KeyCT.C3) == 0 || len(parsed.KeyCT.C4) == 0 ||
			!passportHashPattern.MatchString(parsed.KeyCTHash) ||
			strings.TrimSpace(parsed.DataCTAddr) == "" || !passportHashPattern.MatchString(parsed.DataCTHash) {
			return fmt.Errorf("hybridCt must include key_ct, 64-character key_ct_hash, data_ct_addr, and 64-character data_ct_hash")
		}
		if !sha256CommitmentPattern.MatchString(cipherHash) {
			return fmt.Errorf("cipherHash must be a sha256 commitment when hybridCt is provided")
		}
		calculatedHash, err := hybridCipherHash(&parsed)
		if err != nil || calculatedHash != cipherHash {
			return fmt.Errorf("cipherHash does not match hybridCt")
		}
		hybridCT = &parsed
	}

	binding, err := s.GetIdentityBinding(ctx, uploaderUserID)
	if err != nil {
		return err
	}
	if binding.Status != activeStatus {
		return fmt.Errorf("identity binding is not ACTIVE for userId %s", uploaderUserID)
	}
	callerIdentity, err := ctx.GetClientIdentity().GetID()
	if err != nil {
		return fmt.Errorf("failed to resolve transaction identity: %w", err)
	}
	if callerIdentity != binding.IdentityID || callerIdentity != uploaderFabricIdentity {
		return fmt.Errorf("transaction identity does not match the user binding")
	}

	key := dataRecordPrefix + dataID
	existing, err := ctx.GetStub().GetState(key)
	if err != nil {
		return fmt.Errorf("failed to read data record: %w", err)
	}
	if existing != nil {
		return fmt.Errorf("dataId already exists: %s", dataID)
	}

	record := DataRecord{
		DataID:                 dataID,
		UploaderUserID:         uploaderUserID,
		UploaderFabricIdentity: uploaderFabricIdentity,
		StorageURL:             storageURL,
		PlainHash:              plainHash,
		CipherHash:             cipherHash,
		Timestamp:              timestamp,
		HybridCT:               hybridCT,
	}
	payload, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("failed to serialize data record: %w", err)
	}
	if err := ctx.GetStub().PutState(key, payload); err != nil {
		return fmt.Errorf("failed to store data record: %w", err)
	}
	return nil
}

func (s *SmartContract) GetDataRecord(ctx contractapi.TransactionContextInterface, dataID string) (*DataRecord, error) {
	if strings.TrimSpace(dataID) == "" {
		return nil, fmt.Errorf("dataId is required")
	}
	payload, err := ctx.GetStub().GetState(dataRecordPrefix + dataID)
	if err != nil {
		return nil, fmt.Errorf("failed to read data record: %w", err)
	}
	if payload == nil {
		return nil, fmt.Errorf("data record not found for dataId %s", dataID)
	}
	var record DataRecord
	if err := json.Unmarshal(payload, &record); err != nil {
		return nil, fmt.Errorf("failed to deserialize data record: %w", err)
	}
	return &record, nil
}

type AccessRecord struct {
	UserID         string `json:"userId"`
	DataID         string `json:"dataId"`
	Timestamp      string `json:"timestamp"`
	FabricIdentity string `json:"fabricIdentity"`
	Result         string `json:"result"`
	ErrorCode      string `json:"errorCode"`
	TxID           string `json:"txId"`
}

type DataAccessResult struct {
	Data   *DataRecord   `json:"data"`
	Access *AccessRecord `json:"access"`
}

func (s *SmartContract) CheckDataAccess(
	ctx contractapi.TransactionContextInterface,
	dataID string,
	userID string,
	passportHash string,
) (*DataRecord, error) {
	if strings.TrimSpace(dataID) == "" {
		return nil, fmt.Errorf("dataId is required")
	}
	if err := validateUserID(userID); err != nil {
		return nil, err
	}
	if err := validatePassportHash(passportHash); err != nil {
		return nil, err
	}
	passportHash = strings.ToLower(passportHash)

	binding, err := s.GetIdentityBinding(ctx, userID)
	if err != nil {
		return nil, err
	}
	if binding.Status != activeStatus {
		return nil, fmt.Errorf("identity binding is not ACTIVE for userId %s", userID)
	}

	identityID, _, err := callerIdentity(ctx)
	if err != nil {
		return nil, err
	}
	if identityID != binding.IdentityID {
		return nil, fmt.Errorf("transaction identity does not match the user binding")
	}

	currentPassport, err := s.GetCurrentPassport(ctx)
	if err != nil {
		return nil, err
	}
	if currentPassport.Status != activeStatus || currentPassport.PassportHash != passportHash {
		return nil, fmt.Errorf("passport is not the current active passport")
	}

	dataRecord, err := s.GetDataRecord(ctx, dataID)
	if err != nil {
		return nil, err
	}

	return dataRecord, nil
}

// Re-check authorization in the result transaction before releasing plaintext.
func (s *SmartContract) RecordDataAccessResult(
	ctx contractapi.TransactionContextInterface,
	dataID string, userID string, passportHash string,
	result string, errorCode string,
) (*DataAccessResult, error) {
	if result != "SUCCESS" && result != "FAILED" {
		return nil, fmt.Errorf("result must be SUCCESS or FAILED")
	}
	if (result == "SUCCESS" && errorCode != "") ||
		(result == "FAILED" && !regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`).MatchString(errorCode)) {
		return nil, fmt.Errorf("errorCode does not match the access result")
	}
	dataRecord, err := s.CheckDataAccess(ctx, dataID, userID, passportHash)
	if err != nil {
		return nil, err
	}
	identityID, _, err := callerIdentity(ctx)
	if err != nil {
		return nil, err
	}

	txTimestamp, err := ctx.GetStub().GetTxTimestamp()
	if err != nil {
		return nil, fmt.Errorf("failed to resolve transaction timestamp: %w", err)
	}
	timestamp := time.Unix(txTimestamp.Seconds, int64(txTimestamp.Nanos)).UTC().Format(time.RFC3339)
	access := &AccessRecord{
		UserID:         userID,
		DataID:         dataID,
		Timestamp:      timestamp,
		FabricIdentity: identityID,
		Result:         result,
		ErrorCode:      errorCode,
		TxID:           ctx.GetStub().GetTxID(),
	}
	payload, err := json.Marshal(access)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize access record: %w", err)
	}
	recordKey := accessRecordPrefix + ctx.GetStub().GetTxID()
	if err := ctx.GetStub().PutState(recordKey, payload); err != nil {
		return nil, fmt.Errorf("failed to store access record: %w", err)
	}
	indexKey, err := ctx.GetStub().CreateCompositeKey(accessRecordIndexObjectType, []string{dataID, ctx.GetStub().GetTxID()})
	if err != nil {
		return nil, fmt.Errorf("failed to create access record index: %w", err)
	}
	if err := ctx.GetStub().PutState(indexKey, []byte(recordKey)); err != nil {
		return nil, fmt.Errorf("failed to store access record index: %w", err)
	}

	return &DataAccessResult{Data: dataRecord, Access: access}, nil
}

type DataQueryResult struct {
	Data     *DataRecord     `json:"data"`
	Accesses []*AccessRecord `json:"accesses"`
}

func (s *SmartContract) GetDataWithAccesses(
	ctx contractapi.TransactionContextInterface,
	dataID string,
	userID string,
) (*DataQueryResult, error) {
	if err := validateUserID(userID); err != nil {
		return nil, err
	}
	binding, err := s.GetIdentityBinding(ctx, userID)
	if err != nil {
		return nil, err
	}
	if binding.Status != activeStatus {
		return nil, fmt.Errorf("identity binding is not ACTIVE for userId %s", userID)
	}
	identityID, _, err := callerIdentity(ctx)
	if err != nil {
		return nil, err
	}
	if identityID != binding.IdentityID {
		return nil, fmt.Errorf("transaction identity does not match the user binding")
	}
	dataRecord, err := s.GetDataRecord(ctx, dataID)
	if err != nil {
		return nil, err
	}

	iterator, err := ctx.GetStub().GetStateByPartialCompositeKey(
		accessRecordIndexObjectType,
		[]string{dataID},
	)
	if err != nil {
		return nil, fmt.Errorf("failed to query access records: %w", err)
	}
	defer iterator.Close()

	accesses := make([]*AccessRecord, 0)
	seen := make(map[string]struct{})
	for iterator.HasNext() {
		item, err := iterator.Next()
		if err != nil {
			return nil, fmt.Errorf("failed to iterate access records: %w", err)
		}
		recordKey := string(item.Value)
		payload, err := ctx.GetStub().GetState(recordKey)
		if err != nil {
			return nil, fmt.Errorf("failed to read access record: %w", err)
		}
		if payload == nil {
			return nil, fmt.Errorf("access record not found: %s", recordKey)
		}
		var access AccessRecord
		if err := json.Unmarshal(payload, &access); err != nil {
			return nil, fmt.Errorf("failed to deserialize access record: %w", err)
		}
		accesses = append(accesses, &access)
		seen[recordKey] = struct{}{}
	}

	legacyIterator, err := ctx.GetStub().GetStateByRange(accessRecordPrefix, accessRecordPrefix+string(rune(0x10ffff)))
	if err != nil {
		return nil, fmt.Errorf("failed to scan legacy access records: %w", err)
	}
	defer legacyIterator.Close()
	for legacyIterator.HasNext() {
		item, err := legacyIterator.Next()
		if err != nil {
			return nil, fmt.Errorf("failed to iterate legacy access records: %w", err)
		}
		if _, ok := seen[item.Key]; ok {
			continue
		}
		var access AccessRecord
		if err := json.Unmarshal(item.Value, &access); err != nil {
			return nil, fmt.Errorf("failed to deserialize legacy access record: %w", err)
		}
		if access.DataID != dataID {
			continue
		}
		accesses = append(accesses, &access)
	}

	return &DataQueryResult{Data: dataRecord, Accesses: accesses}, nil
}

func (s *SmartContract) activeCallerBinding(
	ctx contractapi.TransactionContextInterface, userID string,
) (*IdentityBinding, error) {
	binding, err := s.GetIdentityBinding(ctx, userID)
	if err != nil {
		return nil, err
	}
	if binding.Status != activeStatus {
		return nil, fmt.Errorf("identity binding is not ACTIVE for userId %s", userID)
	}
	identityID, _, err := callerIdentity(ctx)
	if err != nil {
		return nil, err
	}
	if identityID != binding.IdentityID {
		return nil, fmt.Errorf("transaction identity does not match the user binding")
	}
	return binding, nil
}

type IdentityStatusRecord struct {
	UserID                 string `json:"userId"`
	PreviousStatus         string `json:"previousStatus"`
	Status                 string `json:"status"`
	Reason                 string `json:"reason"`
	OperatorUserID         string `json:"operatorUserId"`
	OperatorFabricIdentity string `json:"operatorFabricIdentity"`
	Timestamp              string `json:"timestamp"`
	TxID                   string `json:"txId"`
}

func (s *SmartContract) SetIdentityStatus(
	ctx contractapi.TransactionContextInterface,
	operatorUserID string, targetUserID string, status string, reason string,
) (*IdentityStatusRecord, error) {
	if err := validateUserID(operatorUserID); err != nil {
		return nil, fmt.Errorf("invalid operator: %w", err)
	}
	if err := validateUserID(targetUserID); err != nil {
		return nil, err
	}
	operatorBinding, err := s.GetIdentityBinding(ctx, operatorUserID)
	if err != nil {
		return nil, fmt.Errorf("operator binding is unavailable: %w", err)
	}
	if operatorBinding.Status != activeStatus {
		return nil, fmt.Errorf("operator identity is inactive")
	}
	if status != activeStatus && status != inactiveStatus {
		return nil, fmt.Errorf("status must be ACTIVE or INACTIVE")
	}
	if strings.TrimSpace(reason) == "" || len([]rune(reason)) > 1024 {
		return nil, fmt.Errorf("reason is required and must be at most 1024 characters")
	}
	binding, err := s.GetIdentityBinding(ctx, targetUserID)
	if err != nil {
		return nil, err
	}
	timestamp, err := ctx.GetStub().GetTxTimestamp()
	if err != nil {
		return nil, fmt.Errorf("failed to resolve transaction timestamp: %w", err)
	}
	fabricIdentity, err := ctx.GetClientIdentity().GetID()
	if err != nil {
		return nil, fmt.Errorf("failed to resolve transaction identity: %w", err)
	}
	record := &IdentityStatusRecord{
		UserID: targetUserID, PreviousStatus: binding.Status, Status: status,
		Reason: reason, OperatorUserID: operatorUserID,
		OperatorFabricIdentity: fabricIdentity,
		Timestamp:              time.Unix(timestamp.Seconds, int64(timestamp.Nanos)).UTC().Format(time.RFC3339),
		TxID:                   ctx.GetStub().GetTxID(),
	}
	binding.Status = status
	payload, err := json.Marshal(binding)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize identity binding: %w", err)
	}
	recordPayload, err := json.Marshal(record)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize identity status record: %w", err)
	}
	if err := ctx.GetStub().PutState(bindingKey(targetUserID), payload); err != nil {
		return nil, fmt.Errorf("failed to update identity status: %w", err)
	}
	if err := ctx.GetStub().PutState(identityStatusRecordPrefix+record.TxID, recordPayload); err != nil {
		return nil, fmt.Errorf("failed to store identity status record: %w", err)
	}
	return record, nil
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		connection, err := net.DialTimeout("tcp", "127.0.0.1:9999", time.Second)
		if err != nil {
			os.Exit(1)
		}
		_ = connection.Close()
		return
	}
	chaincode, err := contractapi.NewChaincode(&SmartContract{})
	if err != nil {
		panic(fmt.Sprintf("failed to create data-fence-contract chaincode: %v", err))
	}
	if address := os.Getenv("CHAINCODE_SERVER_ADDRESS"); address != "" {
		server := &shim.ChaincodeServer{
			CCID:     os.Getenv("CHAINCODE_ID"),
			Address:  address,
			CC:       chaincode,
			TLSProps: shim.TLSProperties{Disabled: true},
		}
		if err := server.Start(); err != nil {
			panic(fmt.Sprintf("failed to start data-fence-contract chaincode server: %v", err))
		}
		return
	}
	if err := chaincode.Start(); err != nil {
		panic(fmt.Sprintf("failed to start data-fence-contract chaincode: %v", err))
	}
}
