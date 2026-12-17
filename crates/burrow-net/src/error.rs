#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("no free addresses left in this node's slice of the sandbox address pool")]
    AddressPoolExhausted,

    #[error("node index {index} is outside the pool: only {max} nodes are addressable")]
    NodeIndexOutOfRange { index: u32, max: u32 },

    #[error("address index {index} is outside this node's indices {first}..{end}")]
    LeaseIndexOutOfRange { index: u32, first: u32, end: u32 },

    #[error("address index {index} is already leased to sandbox {sandbox_id}")]
    LeaseIndexInUse { index: u32, sandbox_id: String },

    #[error("{command} failed ({status}): {stderr}")]
    Command {
        command: String,
        status: String,
        stderr: String,
    },
}

pub type Result<T> = std::result::Result<T, NetError>;
