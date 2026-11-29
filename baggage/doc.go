// Package baggage 应用基础设施装配：Apollo / MySQL / Redis / XXL-Job /
// Mongo 的配置结构与 Init 接线。
//
// 本包只管「配置形状 + 客户端构造」：配置文件如何加载（YAML/env/远端配置
// 中心）是宿主决策——请用 [github.com/oekit/pkg/config] 或等价单源，本仓
// 不再自带加载器（原 sdk/baggage/conf 的 go-zero configx 副本不接档，同
// 「utils 不接档」判据）。存储引擎、任务调度、配置中心的产品语义（表结构、
// 任务注册、namespace 治理）都在宿主，不在包内。
//
// # 治理口径
//
// 各子配置 Enable=false（零值）= 该项整体关闭：Init 跳过、返回 nil 句柄，
// 零网络行为。Config.Init 按 Apollo → MySQL → Redis → Mongo → XXL-Job
// 顺序装配，任一步失败即回滚已建资源并返回 error（fail-loud，不留半开
// 连接）。
//
// # 用法
//
//	var cfg baggage.Config
//	if err := config.Load(&cfg, config.WithFile("etc/app.yaml")); err != nil {
//	    return err
//	}
//	b, err := cfg.Init(ctx)
//	if err != nil {
//	    return err
//	}
//	defer b.Close(ctx)
//	// b.Mysql / b.Redis / b.Mongo / b.Apollo / b.XXLJob 交给宿主的
//	// repository / service 层。
//
// # 不在包内
//
//   - 配置加载器（oekit/pkg/config 单源）；
//   - Mongo 索引治理（原 CreateIndexes 为死代码且含 i/j 下标缺陷，0 调用方，
//     按「先 grep 验 0 调用方再删」删除；需要时宿主按集合自行建索引）；
//   - Mongo 命令级 zap 日志（IsZap）——库包级 logger 禁 Default()，可观测
//     走 oekit/tracing，不走 ad-hoc 全局 zap。
package baggage
