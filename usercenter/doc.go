// Package usercenter 用户中心（UserCenter）HTTP 客户端：持 Bearer token
// 换取用户详情。
//
// 本包只管「与用户中心的往来」：会话签发、鉴权中间件、账号映射都是宿主
// 产品决策，不在包内。依赖仅标准库（net/http + encoding/json）——单次
// POST 换详情不需要第三方 HTTP 栈，与本仓 oidc 同律。
//
// # 治理口径
//
// BaseURL 任一为空 = 整体关闭：[New] 返回 error，零网络行为（未配置用户
// 中心的部署不暴露半开的查询面）。
//
// # 用法
//
//	c, err := usercenter.New(usercenter.Config{
//	    BaseURL:    "https://uc.example.com",
//	    DetailPath: "/api/v1/user/detail",
//	})
//	if err != nil {
//	    // 未配置或配置非法
//	}
//	u, err := c.Detail(ctx, bearerToken)
//	// u.ID / u.Mobile / u.Nickname … 交给宿主的会话与展示面。
package usercenter
