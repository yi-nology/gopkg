package baggage

import (
	"context"
	"errors"
	"fmt"

	"github.com/apolloconfig/agollo/v4"
	apolloenv "github.com/apolloconfig/agollo/v4/env/config"
	"github.com/qiniu/qmgo"
	"github.com/redis/go-redis/v9"
	"github.com/xxl-job/xxl-job-executor-go"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// MongoCli qmgo 客户端句柄（保留原 sdk 类型名，迁移方零改名成本）。
type MongoCli struct {
	*qmgo.QmgoClient
}

// Bundle 是 [Config.Init] 的产物：已就绪的客户端集合 + 关停句柄。
// 取代原 sdk 的包级全局变量（GloablConfig / Mysql / Redis …）——全局可变
// 状态让库无法被多实例共用，也让测试互相污染。
type Bundle struct {
	Apollo agollo.Client
	Mysql  *gorm.DB
	Redis  *redis.Client
	XXLJob xxl.Executor
	Mongo  *MongoCli

	cfg *Config
}

// Init 按 Apollo → MySQL → Redis → Mongo → XXL-Job 顺序装配。
// 任一步失败即 Close 已建资源并返回 error（不留半开连接）。
// 全部 Enable=false 时返回空 Bundle（非 nil、无客户端），不是 error——
// 「全部关闭」是合法的本地开发形态。
func (c *Config) Init(ctx context.Context) (*Bundle, error) {
	b := &Bundle{cfg: c}
	fail := func(err error) (*Bundle, error) {
		_ = b.Close(ctx)
		return nil, err
	}

	if c.Apollo.Enable {
		client, err := initApollo(c.Apollo)
		if err != nil {
			return fail(fmt.Errorf("baggage: apollo: %w", err))
		}
		b.Apollo = client
	}
	if c.Mysql.Enable {
		db, err := initMysql(c.Mysql)
		if err != nil {
			return fail(fmt.Errorf("baggage: mysql: %w", err))
		}
		b.Mysql = db
	}
	if c.Redis.Enable {
		rdb, err := initRedis(ctx, c.Redis)
		if err != nil {
			return fail(fmt.Errorf("baggage: redis: %w", err))
		}
		b.Redis = rdb
	}
	if c.Mongo.Enable {
		mc, err := initMongo(ctx, c.Mongo)
		if err != nil {
			return fail(fmt.Errorf("baggage: mongo: %w", err))
		}
		b.Mongo = mc
	}
	if c.XXLJob.Enable {
		b.XXLJob = initXXLJob(c.XXLJob)
	}
	return b, nil
}

// Close 按 XXL-Job → Mongo → Redis → MySQL → Apollo 逆序关停已启用项。
// 幂等：重复 Close 安全。已关闭项（Enable=false 或未装配）直接跳过。
// 各步错误经 errors.Join 聚合上抛——关停不得静默吞错（本仓硬规则）。
func (b *Bundle) Close(ctx context.Context) error {
	if b == nil {
		return nil
	}
	var errs []error
	if b.XXLJob != nil {
		b.XXLJob.Stop()
		b.XXLJob = nil
	}
	if b.Mongo != nil {
		if err := b.Mongo.Close(ctx); err != nil {
			errs = append(errs, fmt.Errorf("baggage: mongo close: %w", err))
		}
		b.Mongo = nil
	}
	if b.Redis != nil {
		if err := b.Redis.Close(); err != nil {
			errs = append(errs, fmt.Errorf("baggage: redis close: %w", err))
		}
		b.Redis = nil
	}
	if b.Mysql != nil {
		if sqlDB, err := b.Mysql.DB(); err == nil {
			if err := sqlDB.Close(); err != nil {
				errs = append(errs, fmt.Errorf("baggage: mysql close: %w", err))
			}
		} else {
			errs = append(errs, fmt.Errorf("baggage: mysql db: %w", err))
		}
		b.Mysql = nil
	}
	if b.Apollo != nil {
		b.Apollo.Close()
		b.Apollo = nil
	}
	return errors.Join(errs...)
}

func initApollo(a ApolloConfig) (agollo.Client, error) {
	cfg := &apolloenv.AppConfig{
		AppID:             a.AppID,
		Cluster:           orDefault(a.Cluster, "default"),
		IP:                a.Endpoint,
		NamespaceName:     orDefault(a.NamespaceName, "application"),
		IsBackupConfig:    a.IsBackupConfig,
		Secret:            a.Secret,
		SyncServerTimeout: 30,
		MustStart:         a.MustStart,
	}
	return agollo.StartWithConfig(func() (*apolloenv.AppConfig, error) {
		return cfg, nil
	})
}

func initMysql(m MysqlConfig) (*gorm.DB, error) {
	db, err := gorm.Open(mysql.Open(m.Dsn()), &gorm.Config{
		// 库不占进程 stdout：原 sdk Init 从未把 LogMode 接到 GORM（死配置），
		// 这里显式 Discard。需要 SQL 日志的宿主在 Init 后自行
		// db.Logger = gormx.NewDefaultLogger(...) 或挂 oekit/tracing/gormotel。
		Logger:               gormlogger.Discard,
		PrepareStmt:          true,
		DisableAutomaticPing: false,
	})
	if err != nil {
		return nil, err
	}
	sqlDB, err := db.DB()
	if err != nil {
		return nil, err
	}
	if m.MaxIdleConns > 0 {
		sqlDB.SetMaxIdleConns(m.MaxIdleConns)
	}
	if m.MaxOpenConns > 0 {
		sqlDB.SetMaxOpenConns(m.MaxOpenConns)
	}
	if err := sqlDB.Ping(); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}
	return db, nil
}

func initRedis(ctx context.Context, r RedisConfig) (*redis.Client, error) {
	client := redis.NewClient(&redis.Options{
		Addr:     r.Addr,
		Password: r.Password,
		DB:       r.DB,
	})
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, err
	}
	return client, nil
}

func initMongo(ctx context.Context, m MongoConfig) (*MongoCli, error) {
	client, err := qmgo.Open(ctx, &qmgo.Config{
		Uri:              m.Uri(),
		Coll:             m.Coll,
		Database:         m.Database,
		MinPoolSize:      &m.MinPoolSize,
		MaxPoolSize:      &m.MaxPoolSize,
		SocketTimeoutMS:  &m.SocketTimeoutMs,
		ConnectTimeoutMS: &m.ConnectTimeoutMs,
		Auth: &qmgo.Credential{
			Username:   m.Username,
			Password:   m.Password,
			AuthSource: m.AuthSource,
		},
	})
	if err != nil {
		return nil, err
	}
	return &MongoCli{QmgoClient: client}, nil
}

func initXXLJob(x XXLJobConfig) xxl.Executor {
	opts := []xxl.Option{
		xxl.ServerAddr(x.ServerAddr),
		xxl.RegistryKey(x.RegistryKey),
	}
	if x.ExecutorIp != "" {
		opts = append(opts, xxl.ExecutorIp(x.ExecutorIp))
	}
	if x.Token != "" {
		opts = append(opts, xxl.AccessToken(x.Token))
	}
	if x.ExecutorPort != "" {
		opts = append(opts, xxl.ExecutorPort(x.ExecutorPort))
	}
	exec := xxl.NewExecutor(opts...)
	exec.Init()
	return exec
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
