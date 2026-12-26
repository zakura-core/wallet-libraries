//! Serve the compact fields extracted from node blocks to the production gRPC client.
use std::{convert::Infallible, sync::Arc};

use tonic::{
    Request, Response, Status,
    body::Body,
    codegen::{BoxFuture, BoxStream, Context, Poll, Service, http, tokio_stream},
    server::{Grpc, ServerStreamingService},
};
use zcash_client_backend::proto::{compact_formats::CompactBlock, service::BlockRange};

#[derive(Clone)]
pub(super) struct Blocks(pub(super) Arc<[CompactBlock]>);

impl Service<http::Request<Body>> for Blocks {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        let blocks = self.clone();
        Box::pin(async move {
            assert!(request.uri().path().ends_with("/GetBlockRange"));
            Ok(Grpc::new(tonic_prost::ProstCodec::default())
                .server_streaming(blocks, request)
                .await)
        })
    }
}

impl ServerStreamingService<BlockRange> for Blocks {
    type Response = CompactBlock;
    type ResponseStream = BoxStream<CompactBlock>;
    type Future = BoxFuture<Response<Self::ResponseStream>, Status>;

    fn call(&mut self, request: Request<BlockRange>) -> Self::Future {
        let range = request.into_inner();
        let start = range.start.unwrap().height;
        let end = range.end.unwrap().height;
        let blocks = self.0.clone();
        assert!((1..=end).contains(&start) && end <= blocks.len() as u64);
        Box::pin(async move {
            let answer = (start..=end).map(move |h| Ok(blocks[h as usize - 1].clone()));
            Ok(Response::new(
                Box::pin(tokio_stream::iter(answer)) as Self::ResponseStream
            ))
        })
    }
}
