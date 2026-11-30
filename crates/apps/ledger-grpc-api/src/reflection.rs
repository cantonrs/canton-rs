//! gRPC Server Reflection (`grpc.reflection.v1` and `grpc.reflection.v1alpha`) backed by
//! the server's `prost_reflect::DescriptorPool` (zero extra crate dependencies).
//!
//! [CANTON-NOTE: SEMANTICS] Both `v1` and `v1alpha` Server Reflection share the exact same
//! protobuf wire tags, so one codec and handler answers both `grpcurl` (`v1` -> `v1alpha`
//! fallback) and any standard gRPC reflection client on both Ledger API and Admin API ports.

use std::{collections::BTreeSet, future::Future, pin::Pin};

use prost::Message;
use prost_reflect::{DescriptorPool, FileDescriptor};
use tokio_stream::Stream;
use tonic::{
    codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder},
    server::{Grpc, StreamingService},
    Code, Request, Response, Status,
};

pub const V1_SERVICE: &str = "grpc.reflection.v1.ServerReflection";
pub const V1ALPHA_SERVICE: &str = "grpc.reflection.v1alpha.ServerReflection";
pub const V1_PATH: &str = "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo";
pub const V1ALPHA_PATH: &str = "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo";

pub fn is_reflection_path(path: &str) -> bool {
    path == V1_PATH || path == V1ALPHA_PATH
}

#[derive(Clone, PartialEq, Message)]
pub struct ServerReflectionRequest {
    #[prost(string, tag = "1")]
    pub host: String,
    #[prost(
        oneof = "server_reflection_request::MessageRequest",
        tags = "3, 4, 5, 6, 7"
    )]
    pub message_request: Option<server_reflection_request::MessageRequest>,
}

pub mod server_reflection_request {
    use prost::Oneof;

    #[derive(Clone, PartialEq, Oneof)]
    pub enum MessageRequest {
        #[prost(string, tag = "3")]
        FileByFilename(String),
        #[prost(string, tag = "4")]
        FileContainingSymbol(String),
        #[prost(message, tag = "5")]
        FileContainingExtension(super::ExtensionRequest),
        #[prost(string, tag = "6")]
        AllExtensionNumbersOfType(String),
        #[prost(string, tag = "7")]
        ListServices(String),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct ExtensionRequest {
    #[prost(string, tag = "1")]
    pub containing_type: String,
    #[prost(int32, tag = "2")]
    pub extension_number: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct ServerReflectionResponse {
    #[prost(string, tag = "1")]
    pub valid_host: String,
    #[prost(message, optional, tag = "2")]
    pub original_request: Option<ServerReflectionRequest>,
    #[prost(
        oneof = "server_reflection_response::MessageResponse",
        tags = "4, 5, 6, 7"
    )]
    pub message_response: Option<server_reflection_response::MessageResponse>,
}

pub mod server_reflection_response {
    use prost::Oneof;

    #[derive(Clone, PartialEq, Oneof)]
    pub enum MessageResponse {
        #[prost(message, tag = "4")]
        FileDescriptorResponse(super::FileDescriptorResponse),
        #[prost(message, tag = "5")]
        AllExtensionNumbersResponse(super::ExtensionNumberResponse),
        #[prost(message, tag = "6")]
        ListServicesResponse(super::ListServiceResponse),
        #[prost(message, tag = "7")]
        ErrorResponse(super::ErrorResponse),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct FileDescriptorResponse {
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub file_descriptor_proto: Vec<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ExtensionNumberResponse {
    #[prost(string, tag = "1")]
    pub base_type_name: String,
    #[prost(int32, repeated, tag = "2")]
    pub extension_number: Vec<i32>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ListServiceResponse {
    #[prost(message, repeated, tag = "1")]
    pub service: Vec<ServiceResponse>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ServiceResponse {
    #[prost(string, tag = "1")]
    pub name: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ErrorResponse {
    #[prost(int32, tag = "1")]
    pub error_code: i32,
    #[prost(string, tag = "2")]
    pub error_message: String,
}

#[derive(Clone, Default)]
pub struct ReflectionCodec;

pub struct ReflectionEncoder;
pub struct ReflectionDecoder;

impl Encoder for ReflectionEncoder {
    type Item = ServerReflectionResponse;
    type Error = Status;

    fn encode(&mut self, item: Self::Item, dst: &mut EncodeBuf<'_>) -> Result<(), Self::Error> {
        item.encode(dst)
            .map_err(|e| Status::internal(format!("reflection encode: {e}")))
    }
}

impl Decoder for ReflectionDecoder {
    type Item = ServerReflectionRequest;
    type Error = Status;

    fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Self::Item>, Self::Error> {
        use bytes::Buf;
        let bytes = src.copy_to_bytes(src.remaining());
        ServerReflectionRequest::decode(bytes)
            .map(Some)
            .map_err(|e| Status::invalid_argument(format!("reflection decode: {e}")))
    }
}

impl Codec for ReflectionCodec {
    type Encode = ServerReflectionResponse;
    type Decode = ServerReflectionRequest;
    type Encoder = ReflectionEncoder;
    type Decoder = ReflectionDecoder;

    fn encoder(&mut self) -> Self::Encoder {
        ReflectionEncoder
    }

    fn decoder(&mut self) -> Self::Decoder {
        ReflectionDecoder
    }
}

fn collect_file_with_deps(
    file: &FileDescriptor,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<Vec<u8>>,
) {
    let name = file.name().to_string();
    if !seen.insert(name) {
        return;
    }
    out.push(file.file_descriptor_proto().encode_to_vec());
    for dep in file.dependencies() {
        collect_file_with_deps(&dep, seen, out);
    }
}

fn file_response(file: &FileDescriptor) -> server_reflection_response::MessageResponse {
    let mut seen = BTreeSet::new();
    let mut protos = Vec::new();
    collect_file_with_deps(file, &mut seen, &mut protos);
    server_reflection_response::MessageResponse::FileDescriptorResponse(FileDescriptorResponse {
        file_descriptor_proto: protos,
    })
}

fn find_symbol_file(pool: &DescriptorPool, symbol: &str) -> Option<FileDescriptor> {
    let sym = symbol.trim_start_matches('.');
    if let Some(svc) = pool.get_service_by_name(sym) {
        return Some(svc.parent_file());
    }
    if let Some(msg) = pool.get_message_by_name(sym) {
        return Some(msg.parent_file());
    }
    if let Some(en) = pool.get_enum_by_name(sym) {
        return Some(en.parent_file());
    }
    if let Some(ext) = pool.get_extension_by_name(sym) {
        return Some(ext.parent_file());
    }
    // Method symbol `<package>.<Service>.<Method>`
    if let Some((svc_name, method_name)) = sym.rsplit_once('.') {
        if let Some(svc) = pool.get_service_by_name(svc_name) {
            if svc.methods().any(|m| m.name() == method_name) {
                return Some(svc.parent_file());
            }
        }
    }
    None
}

fn answer_request(pool: &DescriptorPool, req: ServerReflectionRequest) -> ServerReflectionResponse {
    use server_reflection_request::MessageRequest;
    use server_reflection_response::MessageResponse;

    let valid_host = req.host.clone();
    let msg_resp = match req.message_request.as_ref() {
        Some(MessageRequest::ListServices(_)) => {
            let mut names: BTreeSet<String> =
                pool.services().map(|s| s.full_name().to_string()).collect();
            names.insert(V1_SERVICE.to_string());
            names.insert(V1ALPHA_SERVICE.to_string());
            MessageResponse::ListServicesResponse(ListServiceResponse {
                service: names
                    .into_iter()
                    .map(|name| ServiceResponse { name })
                    .collect(),
            })
        }
        Some(MessageRequest::FileByFilename(filename)) => match pool.get_file_by_name(filename) {
            Some(file) => file_response(&file),
            None => MessageResponse::ErrorResponse(ErrorResponse {
                error_code: Code::NotFound as i32,
                error_message: format!("file not found: {filename}"),
            }),
        },
        Some(MessageRequest::FileContainingSymbol(symbol)) => {
            match find_symbol_file(pool, symbol) {
                Some(file) => file_response(&file),
                None => MessageResponse::ErrorResponse(ErrorResponse {
                    error_code: Code::NotFound as i32,
                    error_message: format!("symbol not found: {symbol}"),
                }),
            }
        }
        Some(MessageRequest::FileContainingExtension(ext_req)) => {
            let found = pool
                .get_message_by_name(ext_req.containing_type.trim_start_matches('.'))
                .and_then(|msg| {
                    msg.extensions()
                        .find(|e| i32::try_from(e.number()).ok() == Some(ext_req.extension_number))
                        .map(|e| e.parent_file())
                });
            match found {
                Some(file) => file_response(&file),
                None => MessageResponse::ErrorResponse(ErrorResponse {
                    error_code: Code::NotFound as i32,
                    error_message: format!(
                        "extension {} on {} not found",
                        ext_req.extension_number, ext_req.containing_type
                    ),
                }),
            }
        }
        Some(MessageRequest::AllExtensionNumbersOfType(ty)) => {
            let numbers = pool
                .get_message_by_name(ty.trim_start_matches('.'))
                .map(|msg| {
                    msg.extensions()
                        .filter_map(|e| i32::try_from(e.number()).ok())
                        .collect()
                })
                .unwrap_or_default();
            MessageResponse::AllExtensionNumbersResponse(ExtensionNumberResponse {
                base_type_name: ty.clone(),
                extension_number: numbers,
            })
        }
        None => MessageResponse::ErrorResponse(ErrorResponse {
            error_code: Code::InvalidArgument as i32,
            error_message: "empty reflection request".to_string(),
        }),
    };

    ServerReflectionResponse {
        valid_host,
        original_request: Some(req),
        message_response: Some(msg_resp),
    }
}

type ReflectionStream =
    Pin<Box<dyn Stream<Item = Result<ServerReflectionResponse, Status>> + Send>>;
type ReflectionFuture =
    Pin<Box<dyn Future<Output = Result<Response<ReflectionStream>, Status>> + Send>>;

struct ReflectionService {
    pool: DescriptorPool,
}

impl StreamingService<ServerReflectionRequest> for ReflectionService {
    type Response = ServerReflectionResponse;
    type ResponseStream = ReflectionStream;
    type Future = ReflectionFuture;

    fn call(
        &mut self,
        request: Request<tonic::Streaming<ServerReflectionRequest>>,
    ) -> Self::Future {
        let pool = self.pool.clone();
        Box::pin(async move {
            let mut inbound = request.into_inner();
            let (tx, rx) =
                tokio::sync::mpsc::channel::<Result<ServerReflectionResponse, Status>>(16);
            tokio::spawn(async move {
                loop {
                    let next = tokio::select! {
                        msg = inbound.message() => msg,
                        _ = tx.closed() => break,
                    };
                    match next {
                        Ok(Some(req)) => {
                            let resp = answer_request(&pool, req);
                            if tx.send(Ok(resp)).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(status) => {
                            let _ = tx.send(Err(status)).await;
                            break;
                        }
                    }
                }
            });
            let stream: ReflectionStream =
                Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx));
            Ok(Response::new(stream))
        })
    }
}

/// Handles a bidirectional `ServerReflectionInfo` stream for `v1` or `v1alpha`.
pub async fn handle_reflection(
    pool: DescriptorPool,
    req: http::Request<tonic::body::Body>,
    inbound_limit: usize,
    outbound_limit: usize,
) -> http::Response<tonic::body::Body> {
    let mut grpc = Grpc::new(ReflectionCodec)
        .max_decoding_message_size(inbound_limit)
        .max_encoding_message_size(outbound_limit);
    grpc.streaming(ReflectionService { pool }, req).await
}
