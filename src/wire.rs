use anyhow::{bail, Result};
use bytes::{BufMut, Bytes, BytesMut};
use quinn::{ReadExactError, RecvStream, SendStream};

pub const HEADER_LEN: usize = 13;
pub const MAX_PAYLOAD: usize = 256 * 1024;

const KIND_DATA: u8 = 1;
const KIND_ACK: u8 = 2;
const KIND_FIN: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Data { seq: u64, payload: Bytes },
    Ack { seq: u64 },
    Fin { seq: u64 },
}

impl Frame {
    pub fn seq(&self) -> u64 {
        match self {
            Self::Data { seq, .. } | Self::Ack { seq } | Self::Fin { seq } => *seq,
        }
    }
}

pub fn encode(frame: &Frame, out: &mut BytesMut) {
    let (kind, payload) = match frame {
        Frame::Data { payload, .. } => (KIND_DATA, Some(payload)),
        Frame::Ack { .. } => (KIND_ACK, None),
        Frame::Fin { .. } => (KIND_FIN, None),
    };
    let len = payload.map_or(0, |p| p.len());
    out.reserve(HEADER_LEN + len);
    out.put_u8(kind);
    out.put_u64(frame.seq());
    out.put_u32(len as u32);
    if let Some(p) = payload {
        out.put_slice(p);
    }
}

pub async fn write_frame(tx: &mut SendStream, frame: &Frame) -> Result<()> {
    let mut buf = BytesMut::with_capacity(HEADER_LEN + 64);
    encode(frame, &mut buf);
    tx.write_all(&buf).await?;
    Ok(())
}

pub async fn read_frame(rx: &mut RecvStream) -> Result<Option<Frame>> {
    let mut head = [0u8; HEADER_LEN];
    match rx.read_exact(&mut head).await {
        Ok(()) => {}
        Err(ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(e) => return Err(e.into()),
    }

    let seq = u64::from_be_bytes(head[1..9].try_into().unwrap());
    let len = u32::from_be_bytes(head[9..13].try_into().unwrap()) as usize;
    if len > MAX_PAYLOAD {
        bail!("frame {seq} declares {len} bytes, limit is {MAX_PAYLOAD}");
    }

    let payload = if len == 0 {
        Bytes::new()
    } else {
        let mut buf = vec![0u8; len];
        rx.read_exact(&mut buf).await?;
        Bytes::from(buf)
    };

    match head[0] {
        KIND_DATA => Ok(Some(Frame::Data { seq, payload })),
        KIND_ACK => Ok(Some(Frame::Ack { seq })),
        KIND_FIN => Ok(Some(Frame::Fin { seq })),
        other => bail!("unknown frame kind {other}"),
    }
}

pub fn payload_pattern(len: usize) -> Bytes {
    let mut buf = BytesMut::with_capacity(len);
    for i in 0..len {
        buf.put_u8((i % 251) as u8);
    }
    buf.freeze()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_layout_is_stable() {
        let mut buf = BytesMut::new();
        encode(
            &Frame::Data {
                seq: 7,
                payload: Bytes::from_static(b"abc"),
            },
            &mut buf,
        );
        assert_eq!(buf.len(), HEADER_LEN + 3);
        assert_eq!(buf[0], KIND_DATA);
        assert_eq!(u64::from_be_bytes(buf[1..9].try_into().unwrap()), 7);
        assert_eq!(u32::from_be_bytes(buf[9..13].try_into().unwrap()), 3);
    }
}
