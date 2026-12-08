#![forbid(unsafe_code)]
//! Transferencia de archivos por chunks, validada y libre de path traversal.

use aegis_session::SessionMessage;

use super::ClientError;

pub const MAX_FILE: usize = 64 * 1024 * 1024;
pub const MAX_NAME: usize = 255;
pub const DEFAULT_CHUNK: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedFile {
    pub name: String,
    pub data: Vec<u8>,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && name.bytes().all(|b| b >= 0x20 && b != 0x7f)
}

/// Divide un archivo en mensajes `FileChunk` con offsets secuenciales.
pub fn chunk_file(
    name: &str,
    data: &[u8],
    chunk_size: usize,
    transfer_id: u64,
) -> Result<Vec<SessionMessage>, ClientError> {
    if !valid_name(name) {
        return Err(ClientError::InvalidFile("nombre no seguro".into()));
    }
    if data.len() > MAX_FILE {
        return Err(ClientError::InvalidFile("archivo demasiado grande".into()));
    }
    if chunk_size == 0 || chunk_size > 1024 * 1024 {
        return Err(ClientError::InvalidFile("tamaño de chunk inválido".into()));
    }

    let total = data.len() as u64;
    if total == 0 {
        return Ok(vec![SessionMessage::FileChunk {
            transfer_id,
            offset: 0,
            total: 0,
            name: name.to_string(),
            data: Vec::new(),
            final_chunk: true,
        }]);
    }

    let mut out = Vec::new();
    for (index, chunk) in data.chunks(chunk_size).enumerate() {
        let offset = (index * chunk_size) as u64;
        out.push(SessionMessage::FileChunk {
            transfer_id,
            offset,
            total,
            name: name.to_string(),
            data: chunk.to_vec(),
            final_chunk: offset as usize + chunk.len() == data.len(),
        });
    }
    Ok(out)
}

/// Reensambla chunks verificando identidad, offsets y tamaño total.
#[derive(Debug)]
pub struct FileAssembler {
    transfer_id: u64,
    name: String,
    total: u64,
    data: Vec<u8>,
    done: bool,
}

impl FileAssembler {
    pub fn new(transfer_id: u64) -> Self {
        Self {
            transfer_id,
            name: String::new(),
            total: 0,
            data: Vec::new(),
            done: false,
        }
    }

    pub fn push(&mut self, msg: &SessionMessage) -> Result<Option<CompletedFile>, ClientError> {
        let (id, offset, total, name, bytes, final_chunk) = match msg {
            SessionMessage::FileChunk {
                transfer_id,
                offset,
                total,
                name,
                data,
                final_chunk,
            } => (*transfer_id, *offset, *total, name, data, *final_chunk),
            _ => return Err(ClientError::Transfer("mensaje no es FileChunk".into())),
        };

        if self.done {
            return Err(ClientError::Transfer("transferencia ya completada".into()));
        }
        if id != self.transfer_id {
            return Err(ClientError::Transfer("ID de transferencia distinto".into()));
        }
        if self.name.is_empty() {
            if total as usize > MAX_FILE || !valid_name(name) {
                return Err(ClientError::InvalidFile("nombre o tamaño inválido".into()));
            }
            self.name = name.clone();
            self.total = total;
        } else if name != &self.name || total != self.total {
            return Err(ClientError::Transfer("metadatos inconsistentes".into()));
        }
        if offset != self.data.len() as u64 {
            return Err(ClientError::Transfer("offset fuera de orden".into()));
        }
        let new_len = offset as usize + bytes.len();
        if new_len > self.total as usize || new_len > MAX_FILE {
            return Err(ClientError::Transfer(
                "chunk excede el total declarado".into(),
            ));
        }
        self.data.extend_from_slice(bytes);

        if final_chunk {
            if self.data.len() as u64 != self.total {
                return Err(ClientError::Transfer("total declarado incorrecto".into()));
            }
            self.done = true;
            return Ok(Some(CompletedFile {
                name: self.name.clone(),
                data: self.data.clone(),
            }));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_and_assemble_roundtrip() {
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let chunks = chunk_file("informe.txt", &data, 1024, 1).expect("chunk");
        assert_eq!(chunks.len(), 5);

        let mut assembler = FileAssembler::new(1);
        let mut result = None;
        for chunk in &chunks {
            if let Some(file) = assembler.push(chunk).expect("push") {
                result = Some(file);
            }
        }
        let file = result.expect("archivo completado");
        assert_eq!(file.name, "informe.txt");
        assert_eq!(file.data, data);
    }

    #[test]
    fn empty_file_is_one_chunk() {
        let chunks = chunk_file("vacio.txt", &[], 1024, 2).expect("chunk");
        assert_eq!(chunks.len(), 1);
        let mut assembler = FileAssembler::new(2);
        assert!(assembler.push(&chunks[0]).expect("push").is_some());
    }

    #[test]
    fn rejects_traversal_and_bad_offsets() {
        assert!(chunk_file("../secreto", &[1], 10, 1).is_err());
        assert!(chunk_file("", &[1], 10, 1).is_err());

        let chunks = chunk_file("a.bin", &[1, 2, 3, 4], 2, 3).expect("chunk");
        let mut assembler = FileAssembler::new(3);
        let mut bad = chunks[1].clone();
        if let SessionMessage::FileChunk { offset, .. } = &mut bad {
            *offset = 99;
        }
        assert!(assembler.push(&chunks[0]).is_ok());
        assert!(assembler.push(&bad).is_err());
    }
}
