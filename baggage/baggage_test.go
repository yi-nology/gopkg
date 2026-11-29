package baggage

import (
	"context"
	"strings"
	"testing"
)

func TestConfigInit_AllDisabled(t *testing.T) {
	cfg := Config{} // 全零值 = 全关
	b, err := cfg.Init(context.Background())
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if b == nil {
		t.Fatal("Init returned nil bundle for all-disabled config")
	}
	if b.Mysql != nil || b.Redis != nil || b.Mongo != nil || b.Apollo != nil || b.XXLJob != nil {
		t.Fatalf("all-disabled bundle must have no clients: %+v", b)
	}
	if err := b.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// 幂等
	if err := b.Close(context.Background()); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestBundleClose_NilSafe(t *testing.T) {
	var b *Bundle
	if err := b.Close(context.Background()); err != nil {
		t.Fatalf("nil Close: %v", err)
	}
}

func TestMysqlConfigDsn(t *testing.T) {
	m := MysqlConfig{
		Username: "root",
		Password: "pw",
		Path:     "127.0.0.1",
		Port:     "3306",
		Dbname:   "app",
	}
	got := m.Dsn()
	want := "root:pw@tcp(127.0.0.1:3306)/app?charset=utf8mb4&parseTime=True&loc=Local"
	if got != want {
		t.Fatalf("Dsn = %q, want %q", got, want)
	}

	m.Config = "charset=utf8&parseTime=true"
	got = m.Dsn()
	want = "root:pw@tcp(127.0.0.1:3306)/app?charset=utf8&parseTime=true"
	if got != want {
		t.Fatalf("Dsn(custom) = %q, want %q", got, want)
	}
}

func TestMongoConfigUri(t *testing.T) {
	m := MongoConfig{
		Database: "app",
		Hosts: []MongoHost{
			{Host: "10.0.0.1", Port: "27017"},
			{Host: "10.0.0.2", Port: "27017"},
		},
	}
	got := m.Uri()
	want := "mongodb://10.0.0.1:27017,10.0.0.2:27017/app"
	if got != want {
		t.Fatalf("Uri = %q, want %q", got, want)
	}

	m.Options = "replicaSet=rs0"
	got = m.Uri()
	want = "mongodb://10.0.0.1:27017,10.0.0.2:27017/app?replicaSet=rs0"
	if got != want {
		t.Fatalf("Uri(opts) = %q, want %q", got, want)
	}
}

func TestMongoConfigUri_EmptyHosts(t *testing.T) {
	m := MongoConfig{Database: "app"}
	got := m.Uri()
	if !strings.HasPrefix(got, "mongodb:///app") && got != "mongodb:///app" {
		// 空 hosts 拼出 "mongodb:///app"——调用方应在 Init 前校验，
		// 这里只钉住不 panic、格式稳定。
		t.Fatalf("Uri = %q", got)
	}
}

func TestOrDefault(t *testing.T) {
	if got := orDefault("", "x"); got != "x" {
		t.Fatalf("empty: %q", got)
	}
	if got := orDefault("y", "x"); got != "y" {
		t.Fatalf("set: %q", got)
	}
}
