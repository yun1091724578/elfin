//! Preserve Elfin's synchronous stream-open errors for untyped callers.
//!
//! Corin 1.8.0's generated typed-to-wire bridge returns Ok after forwarding even
//! a pre-frame producer failure to its sink. Keep that bridge for every frame,
//! but surface an immediate empty failure at open, just like native dispatch.
//! Remove this adapter when Corin propagates those errors from the bridge.
use corin::core::{
    BoxFuture, CallContext, CallPayload, Config, Ctx, Disposable, Dyn, ExternService, Iface,
    NativeReply, Result, StreamSink,
};
use std::any::{Any, TypeId};
use std::future::poll_fn;
use std::sync::Arc;
use std::task::Poll;

/// A malformed frame from a wire-only producer used to reach the caller as a
/// JSON item. Corin now decodes it in the bridge. Keep it distinct from a
/// transport failure, especially when checking for frames after a terminal.
pub fn wire_decode_error(error: &corin::core::Error) -> Option<&str> {
    error
        .downcast_ref::<corin::core::ErrorPayload>()
        .filter(|payload| payload.code == "host.stream_deserialization_failed")
        .map(|payload| payload.error.as_str())
}

/// Register the same typed interface and generated adapter as Service::provide.
pub fn provide_streaming<T: ?Sized + Send + Sync + 'static>(
    ctx: &Ctx,
    key: &str,
    adapter: fn(Arc<T>) -> Arc<dyn ExternService>,
    service: Arc<T>,
) -> Result<Disposable> {
    let wire = OpenErrors(adapter(service.clone()));
    ctx.provide(key, Dyn::new(Iface(service)).with_adapter(Arc::new(wire)))
}

struct OpenErrors(Arc<dyn ExternService>);

impl ExternService for OpenErrors {
    fn call_stream(
        &self,
        ctx: CallContext,
        method: String,
        args: Config,
        sink: StreamSink,
    ) -> BoxFuture<Result<()>> {
        if !self.0.is_method_stream(&method) {
            return self.0.call_stream(ctx, method, args, sink);
        }
        // Only the wire path needs a one-frame lookahead. Never consume an
        // accepted frame while deciding whether to return a stream handle.
        let (input, mut stream) = StreamSink::new(1);
        let mut produce = self.0.call_stream(ctx, method, args, input.clone());
        Box::pin(async move {
            let first = poll_fn(|cx| Poll::Ready(produce.as_mut().poll(cx))).await;
            let pending = first.is_pending();
            if let Poll::Ready(result) = first {
                result?;
                if input.is_finished() && input.buffered() == 0 {
                    stream.next().await?;
                    sink.close();
                    return Ok(());
                }
            }
            let rest = async move {
                if pending {
                    produce.await
                } else {
                    Ok(())
                }
            };
            sink.bridge_from(input, stream, rest, Ok, "host.stream_serialization_failed")
                .await;
            Ok(())
        })
    }

    fn service(&self) -> &str {
        self.0.service()
    }
    fn version(&self) -> u32 {
        self.0.version()
    }
    fn methods(&self) -> Vec<String> {
        self.0.methods()
    }
    fn has_method(&self, method: &str) -> bool {
        self.0.has_method(method)
    }
    fn stream_window(&self) -> usize {
        self.0.stream_window()
    }
    fn is_async_stream(&self) -> bool {
        self.0.is_async_stream()
    }
    fn is_method_stream(&self, method: &str) -> bool {
        self.0.is_method_stream(method)
    }
    fn trace_native_calls(&self) -> bool {
        self.0.trace_native_calls()
    }
    fn track_in_flight_calls(&self) -> bool {
        self.0.track_in_flight_calls()
    }
    fn variant_sha256(&self) -> Option<Arc<str>> {
        self.0.variant_sha256()
    }
    fn call(&self, ctx: CallContext, method: String, args: Config) -> BoxFuture<Result<Config>> {
        self.0.call(ctx, method, args)
    }
    fn supports_native_method(&self, method: &str, args: TypeId, reply: TypeId) -> bool {
        self.0.supports_native_method(method, args, reply)
    }
    fn call_native(
        &self,
        ctx: CallContext,
        method: &'static str,
        args: CallPayload,
    ) -> BoxFuture<Result<NativeReply>> {
        self.0.call_native(ctx, method, args)
    }
    fn supports_native_stream(&self, method: &str, args: TypeId, item: TypeId) -> bool {
        self.0.supports_native_stream(method, args, item)
    }
    fn call_native_stream(
        &self,
        ctx: CallContext,
        method: &'static str,
        args: CallPayload,
        sink: Box<dyn Any + Send>,
    ) -> BoxFuture<Result<()>> {
        self.0.call_native_stream(ctx, method, args, sink)
    }
}
