//! 순수 Rust `std` 경량 병렬 스레드 풀 (외부 rayon 미사용)

use std::sync::{Arc, Mutex};
use std::thread;

pub fn parallel_map<T, R, F>(items: &[T], num_threads: usize, f: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    let total = items.len();
    if total == 0 {
        return Vec::new();
    }
    let workers = num_threads.max(1).min(total);
    if workers <= 1 || total <= 2 {
        return items.iter().map(&f).collect();
    }

    let chunk_size = (total + workers - 1) / workers;
    let results: Arc<Mutex<Vec<(usize, Vec<R>)>>> = Arc::new(Mutex::new(Vec::with_capacity(workers)));

    thread::scope(|scope| {
        for (chunk_idx, chunk) in items.chunks(chunk_size).enumerate() {
            let res_ref = Arc::clone(&results);
            let f_ref = &f;
            scope.spawn(move || {
                let mut local = Vec::with_capacity(chunk.len());
                for item in chunk {
                    local.push(f_ref(item));
                }
                if let Ok(mut guard) = res_ref.lock() {
                    guard.push((chunk_idx, local));
                }
            });
        }
    });

    let mut collected = Arc::try_unwrap(results)
        .ok()
        .and_then(|m| m.into_inner().ok())
        .unwrap_or_default();
    collected.sort_by_key(|(idx, _)| *idx);
    let mut flat = Vec::with_capacity(total);
    for (_, mut part) in collected {
        flat.append(&mut part);
    }
    flat
}
