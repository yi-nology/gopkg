package baggage

// Config 应用基础设施总配置。字段形状可被 YAML / env / 远端配置中心填充；
// Enable 为各子项启停开关（零值 = 关闭）。
//
// 标签只保留 yaml/json——原 mapstructure 是 viper 专用、json 上的
// ",optional" 是 go-zero 方言，标准库与 oekit/pkg/config 均不识别。
type Config struct {
	Apollo ApolloConfig `yaml:"apollo" json:"apollo"`
	Mysql  MysqlConfig  `yaml:"mysql" json:"mysql"`
	Redis  RedisConfig  `yaml:"redis" json:"redis"`
	XXLJob XXLJobConfig `yaml:"xxlJob" json:"xxlJob"`
	Mongo  MongoConfig  `yaml:"mongo" json:"mongo"`
}

// ApolloConfig Apollo 配置中心接入。
type ApolloConfig struct {
	Enable bool   `yaml:"enable" json:"enable"`
	AppID  string `yaml:"appId" json:"appId"`
	// Cluster 集群名，缺省 "default"。
	Cluster string `yaml:"cluster" json:"cluster"`
	// NamespaceName 命名空间，缺省 "application"。
	NamespaceName string `yaml:"namespaceName" json:"namespaceName"`
	Endpoint      string `yaml:"endpoint" json:"endpoint"`
	Dynamic       bool   `yaml:"dynamic" json:"dynamic"`
	Interval      int    `yaml:"interval" json:"interval"`
	Secret        string `yaml:"secret" json:"secret"`
	// IsBackupConfig 是否使用本地备份配置。
	IsBackupConfig bool `yaml:"isBackupConfig" json:"isBackupConfig"`
	// MustStart 启动失败是否直接 fail-fast。
	MustStart bool `yaml:"mustStart" json:"mustStart"`
}

// RedisConfig Redis 连接配置。Addr 形如 "host:port"。
type RedisConfig struct {
	Enable   bool   `yaml:"enable" json:"enable"`
	Addr     string `yaml:"addr" json:"addr"`
	Password string `yaml:"password" json:"password"`
	DB       int    `yaml:"db" json:"db"`
}

// MysqlConfig MySQL / GORM 连接配置。
type MysqlConfig struct {
	Enable       bool   `yaml:"enable" json:"enable"`
	Prefix       string `yaml:"prefix" json:"prefix"`
	Port         string `yaml:"port" json:"port"`
	Config       string `yaml:"config" json:"config"`
	Dbname       string `yaml:"db-name" json:"db-name"`
	Username     string `yaml:"username" json:"username"`
	Password     string `yaml:"password" json:"password"`
	Path         string `yaml:"path" json:"path"`
	Engine       string `yaml:"engine" json:"engine"`
	LogMode      string `yaml:"log-mode" json:"log-mode"`
	MaxIdleConns int    `yaml:"max-idle-conns" json:"max-idle-conns"`
	MaxOpenConns int    `yaml:"max-open-conns" json:"max-open-conns"`
	Singular     bool   `yaml:"singular" json:"singular"`
	LogZap       bool   `yaml:"log-zap" json:"log-zap"`
}

// Dsn 拼接 GORM DSN。缺省参数按 go-sql-driver 惯例：
// parseTime=true 让 time.Time 正确映射 DATETIME。
func (m MysqlConfig) Dsn() string {
	cfg := m.Config
	if cfg == "" {
		cfg = "charset=utf8mb4&parseTime=True&loc=Local"
	}
	return m.Username + ":" + m.Password + "@tcp(" + m.Path + ":" + m.Port + ")/" + m.Dbname + "?" + cfg
}

// XXLJobConfig XXL-Job 执行器接入。
type XXLJobConfig struct {
	Enable       bool   `yaml:"enable" json:"enable"`
	ServerAddr   string `yaml:"serverAddr" json:"serverAddr"`
	Token        string `yaml:"token" json:"token"`
	ExecutorIp   string `yaml:"executorIp" json:"executorIp"`
	ExecutorPort string `yaml:"executorPort" json:"executorPort"`
	RegistryKey  string `yaml:"registryKey" json:"registryKey"`
}

// MongoHost 单个 MongoDB 节点。
type MongoHost struct {
	Host string `yaml:"host" json:"host"`
	Port string `yaml:"port" json:"port"`
}

// MongoConfig MongoDB 连接配置（qmgo）。
type MongoConfig struct {
	Enable           bool        `yaml:"enable" json:"enable"`
	Coll             string      `yaml:"coll" json:"coll"`
	Options          string      `yaml:"options" json:"options"`
	Database         string      `yaml:"database" json:"database"`
	Username         string      `yaml:"username" json:"username"`
	Password         string      `yaml:"password" json:"password"`
	AuthSource       string      `yaml:"auth-source" json:"auth-source"`
	MinPoolSize      uint64      `yaml:"min-pool-size" json:"min-pool-size"`
	MaxPoolSize      uint64      `yaml:"max-pool-size" json:"max-pool-size"`
	SocketTimeoutMs  int64       `yaml:"socket-timeout-ms" json:"socket-timeout-ms"`
	ConnectTimeoutMs int64       `yaml:"connect-timeout-ms" json:"connect-timeout-ms"`
	Hosts            []MongoHost `yaml:"hosts" json:"hosts"`
}

// Uri 拼接 MongoDB 连接串。
func (m MongoConfig) Uri() string {
	hosts := make([]string, 0, len(m.Hosts))
	for _, h := range m.Hosts {
		if h.Host != "" && h.Port != "" {
			hosts = append(hosts, h.Host+":"+h.Port)
		}
	}
	if m.Options != "" {
		return "mongodb://" + joinComma(hosts) + "/" + m.Database + "?" + m.Options
	}
	return "mongodb://" + joinComma(hosts) + "/" + m.Database
}

func joinComma(ss []string) string {
	switch len(ss) {
	case 0:
		return ""
	case 1:
		return ss[0]
	}
	n := len(ss) - 1
	for _, s := range ss {
		n += len(s)
	}
	b := make([]byte, 0, n)
	for i, s := range ss {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, s...)
	}
	return string(b)
}
