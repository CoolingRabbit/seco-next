use thiserror::Error;

#[derive(Debug, Error)]
pub enum SecoError {
    #[error("网络 I/O 错误: {0}")]
    Io(#[from] std::io::Error),

    #[error("操作超时: {0}")]
    Timeout(String),

    #[error("TLS 连接或证书验证失败: {0}")]
    Tls(String),

    #[error("配置错误: {0}")]
    Config(String),

    #[error("协议错误: {0}")]
    Protocol(String),

    #[error("网关拒绝认证（状态码 {code}）: {message}")]
    AuthRejected { code: i64, message: String },

    #[error("二次验证码错误或已失效")]
    MfaRejected,

    #[error("登录已被取消")]
    Cancelled,

    #[error("网关强制要求主机合规检查（检查类型 {check}，模式 {mode}），本客户端不会伪造合规结果")]
    EndpointCheckRequired { check: u8, mode: u8 },

    #[error("网关强制要求修改密码: {0}")]
    PasswordChangeRequired(String),

    #[error("会话被网关强制下线（Kickout）")]
    Kicked,

    #[error("重连后分配的虚拟 IP 发生变化（{old} -> {new}），会话已失效，请重新登录")]
    VipChanged { old: String, new: String },

    #[error("需要输入短信/邮箱验证码但未收到回调")]
    MfaCallbackMissing,

    #[error("VPN 引擎未在运行")]
    NotRunning,
}

pub type Result<T> = std::result::Result<T, SecoError>;

impl SecoError {
    pub fn is_auth_or_policy_failure(&self) -> bool {
        matches!(
            self,
            SecoError::AuthRejected { .. }
                | SecoError::MfaRejected
                | SecoError::Cancelled
                | SecoError::EndpointCheckRequired { .. }
                | SecoError::PasswordChangeRequired(_)
                | SecoError::Kicked
                | SecoError::Tls(_)
        )
    }
}
