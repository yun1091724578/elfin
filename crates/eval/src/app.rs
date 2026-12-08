use cordis::core::App;

pub(crate) async fn close_on_error<T>(
    result: Result<T, String>,
    app: App,
) -> Result<(App, T), String> {
    match result {
        Ok(value) => Ok((app, value)),
        Err(err) => {
            app.close().await;
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cordis::core::Disposable;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[tokio::test]
    async fn close_on_error_runs_disposer_before_returning_original_error() {
        let app = App::new();
        let disposals = Arc::new(AtomicUsize::new(0));
        let disposals_in_effect = Arc::clone(&disposals);
        let _ = app.root.effect(move |_| {
            Disposable::sync(move || {
                disposals_in_effect.fetch_add(1, Ordering::SeqCst);
            })
        });

        let err = match close_on_error(Err::<(), _>("original error".to_string()), app).await {
            Ok((app, ())) => {
                app.close().await;
                panic!("the original error must be returned");
            }
            Err(err) => err,
        };

        assert_eq!(err, "original error");
        assert_eq!(disposals.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn close_on_error_success_transfers_live_app_and_closes_once() {
        let app = App::new();
        let root = app.root_fiber();
        let disposals = Arc::new(AtomicUsize::new(0));
        let disposals_in_effect = Arc::clone(&disposals);
        let _ = app.root.effect(move |_| {
            Disposable::sync(move || {
                disposals_in_effect.fetch_add(1, Ordering::SeqCst);
            })
        });

        let (app, value) = close_on_error(Ok::<_, String>(42), app)
            .await
            .expect("successful initialization must transfer ownership");
        assert_eq!(value, 42);
        assert!(!root.is_disposed());
        assert_eq!(disposals.load(Ordering::SeqCst), 0);

        app.close().await;
        assert!(root.is_disposed());
        assert_eq!(disposals.load(Ordering::SeqCst), 1);
    }
}
