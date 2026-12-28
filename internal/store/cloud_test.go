package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

func TestCloudAccountCRUDAndVersioning(t *testing.T) {
	db, err := Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()

	var id int64
	err = db.Write(ctx, func(tx *Tx) error {
		var err error
		id, err = tx.CreateCloudAccount(CloudAccount{
			Name: "aws-prod", Provider: "aws", ManagedBy: "db", AuthMethod: "default-chain",
			ScopeID: "123456789012", DefaultRegion: "eu-north-1", Regions: []string{"eu-north-1"},
			Config: json.RawMessage(`{"roleArn":"arn:aws:iam::123456789012:role/scan"}`), Enabled: true, CreatedBy: "admin",
		})
		return err
	})
	if err != nil || id <= 0 {
		t.Fatalf("create account = %d, %v", id, err)
	}
	got, err := db.CloudAccount(ctx, id)
	if err != nil || got.Version != 1 || !got.Enabled || len(got.Regions) != 1 {
		t.Fatalf("loaded account = %+v, %v", got, err)
	}
	got.DefaultRegion = "eu-central-1"
	if err := db.Write(ctx, func(tx *Tx) error { return tx.UpdateCloudAccount(got) }); err != nil {
		t.Fatal(err)
	}
	got.Version = 1 // stale version after successful update bumped it to 2
	err = db.Write(ctx, func(tx *Tx) error { return tx.UpdateCloudAccount(got) })
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("stale update err = %v, want ErrConflict", err)
	}
	// YAML-managed accounts are read-only for UI updates and deletes.
	err = db.Write(ctx, func(tx *Tx) error {
		_, err := tx.UpsertYAMLCloudAccount(CloudAccount{Name: "from-yaml", Provider: "aws", AuthMethod: "default-chain", DefaultRegion: "eu-north-1", Regions: []string{"eu-north-1"}, Enabled: true, CreatedBy: "admin"})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	var yamlID int64
	for _, a := range mustAccounts(t, db) {
		if a.Name == "from-yaml" {
			yamlID = a.ID
		}
	}
	yamlAcc, _ := db.CloudAccount(ctx, yamlID)
	yamlAcc.DefaultRegion = "us-east-1"
	err = db.Write(ctx, func(tx *Tx) error { return tx.UpdateCloudAccount(yamlAcc) })
	if !errors.Is(err, ErrManagedByYAML) {
		t.Fatalf("yaml update err = %v, want ErrManagedByYAML", err)
	}
	err = db.Write(ctx, func(tx *Tx) error { return tx.DeleteCloudAccount(yamlID) })
	if !errors.Is(err, ErrManagedByYAML) {
		t.Fatalf("yaml delete err = %v", err)
	}
	if err := db.Write(ctx, func(tx *Tx) error { return tx.DeleteCloudAccount(id) }); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CloudAccount(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted account lookup = %v", err)
	}
}

func mustAccounts(t *testing.T, db *Store) []CloudAccount {
	t.Helper()
	accounts, err := db.CloudAccounts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return accounts
}

func TestCloudSecretsRoundTripAndCascade(t *testing.T) {
	db, err := Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	var id int64
	_ = db.Write(ctx, func(tx *Tx) error {
		var err error
		id, err = tx.CreateCloudAccount(CloudAccount{Name: "sec-acct", Provider: "aws", AuthMethod: "default-chain", Enabled: true, CreatedBy: "admin"})
		return err
	})
	newVer := 0
	err = db.Write(ctx, func(tx *Tx) error {
		var err error
		newVer, err = tx.SaveCloudSecret(SealedCloudSecret{AccountID: id, FieldName: "aws.externalId", WrapMode: "local", WrappedDEK: []byte("dek"), Nonce: make([]byte, 12), Ciphertext: []byte("cipher")}, 1)
		return err
	})
	if err != nil || newVer != 1 {
		t.Fatalf("save secret version = %d, %v", newVer, err)
	}
	sealed, err := db.CloudSecret(ctx, id, "aws.externalId")
	if err != nil || string(sealed.Ciphertext) != "cipher" {
		t.Fatalf("read sealed secret = %+v, %v", sealed, err)
	}
	err = db.Write(ctx, func(tx *Tx) error {
		_, err := tx.ClearCloudSecret(id, "aws.externalId", 99)
		return err
	})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("clear with wrong version = %v", err)
	}
	if err := db.Write(ctx, func(tx *Tx) error { return tx.DeleteCloudAccount(id) }); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CloudSecret(ctx, id, "aws.externalId"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cascade left secret behind: %v", err)
	}
}

func TestCloudClusterDiscoveryEnrollAndContextSnapshot(t *testing.T) {
	db, err := Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	var accountID, clusterRowID int64
	_ = db.Write(ctx, func(tx *Tx) error {
		var err error
		accountID, err = tx.CreateCloudAccount(CloudAccount{Name: "aws-eu", Provider: "aws", AuthMethod: "default-chain", ScopeID: "123456789012", Enabled: true, CreatedBy: "admin"})
		if err != nil {
			return err
		}
		clusterRowID, err = tx.SaveDiscoveredCloudCluster(CloudCluster{AccountID: accountID, Provider: "aws", Platform: "eks", NativeID: "arn:aws:eks:eu-north-1:123456789012:cluster/goat", Name: "goat", Region: "eu-north-1", KubernetesVersion: "1.35", EndpointURL: "https://example.eks.amazonaws.com"})
		return err
	})
	_ = db.Write(ctx, func(tx *Tx) error {
		cc, _ := tx.CloudCluster(clusterRowID)
		cc.Enrolled = true
		cc.TargetName = "aws/goat"
		if err := tx.EnrollCloudCluster(cc); err != nil {
			return err
		}
		again, err := tx.SaveDiscoveredCloudCluster(CloudCluster{AccountID: accountID, Provider: "aws", Platform: "eks", NativeID: cc.NativeID, Name: "goat", Region: "eu-north-1", KubernetesVersion: "1.35.1"})
		if err != nil || again != clusterRowID {
			t.Fatalf("upsert id changed: %d != %d (%v)", again, clusterRowID, err)
		}
		return nil
	})
	loaded, err := db.CloudCluster(ctx, clusterRowID)
	if err != nil || loaded.TargetName != "aws/goat" || !loaded.Enrolled || loaded.KubernetesVersion != "1.35.1" {
		t.Fatalf("loaded cluster after rediscovery = %+v, %v", loaded, err)
	}

	var scanID int64
	var savedClusterID string
	_ = db.Write(ctx, func(tx *Tx) error {
		var err error
		scanID, err = tx.StartScan(Scan{Target: "aws/goat", Trigger: "manual", Version: "test"})
		if err != nil {
			return err
		}
		cid, err := tx.SaveCluster("ks-uid-1", "", domain.ClusterMetadata{Name: "goat", Server: loaded.EndpointURL})
		if err != nil {
			return err
		}
		savedClusterID = cid
		if err := tx.CompleteScan(Scan{ID: scanID, ClusterID: cid, Status: ScanSucceeded}); err != nil {
			return err
		}
		if err := tx.SaveCloudScanContext(scanID, &domain.CloudState{
			Provider: "aws", Platform: "eks", ScopeID: "123456789012", Region: "eu-north-1",
			EKS: &domain.EKSContext{Status: "ACTIVE", KubernetesVersion: "1.35"},
		}); err != nil {
			return err
		}
		return tx.LinkCloudClusterByScan(scanID, cid, "ks-uid-1")
	})
	_ = savedClusterID
	after, _ := db.CloudCluster(ctx, clusterRowID)
	if after.ClusterID == "" || after.KubeSystemUID != "ks-uid-1" {
		t.Fatalf("link missing: %+v", after)
	}
	snap, err := db.CloudScanContext(ctx, scanID)
	if err != nil || snap.EKS == nil || snap.EKS.KubernetesVersion != "1.35" {
		t.Fatalf("scan context snapshot = %+v, %v", snap, err)
	}
	latest, lscan, err := db.LatestCloudScanContext(ctx, clusterRowID)
	if err != nil || lscan != scanID || latest.ScopeID != "123456789012" {
		t.Fatalf("latest context = %d, %+v, %v", lscan, latest, err)
	}
}
