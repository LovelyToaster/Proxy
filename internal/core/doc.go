// Package core 组装代理服务及控制面。启动入口拥有监听器和接管资源，
// 退出时先解除接管，再关闭入口、等待连接和后台任务，最后保存统计。
// 配置发布由 updates 串行化，转发读取不可变的 routeSnapshot。
// 增加指标时依次检查 stats.go 的取样、stats 包的聚合和持久化、
// overview.go 的展示转换，以及 CLI 与 Web 的时间范围和缺失值。
package core
