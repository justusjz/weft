//! A lock-free LIFO stack of a fixed set of values (a Treiber stack), for
//! pools of buffers: the value used last is reused first, so the pool's
//! working set stays as small as what's actually in use, which is good for
//! caches, the TLB and resident memory.
//!
//! The values live in nodes, which are linked by index. The top of the
//! stack is one `AtomicU64` holding the top node's index and a tag that
//! changes with every push and pop. A pop reads the top and the node after
//! it, and CASes the top from one to the other; a push links its node to
//! the top, and CASes the top to the node. Each publishes a complete
//! change in one CAS, so there is no half-done state for another thread to
//! wait on, and a CAS fails only if another thread's succeeded: lock-free.
//! Several nodes can be popped or pushed with one CAS, too.
//!
//! The tag rules out ABA: a pop that read the top and the node after it
//! must not succeed if, meanwhile, that top was popped and pushed back on
//! with a different node after it. With a 24-bit index, the tag has 40
//! bits: it would take 2^40 pushes and pops during one CAS attempt to wrap
//! around. Nodes are never freed, so a stale read of a node's `next` reads
//! a valid index or nothing, and the CAS then fails.
//!
//! Soundness: the `unsafe` code relies on a node's value being accessed
//! only by the thread that owns it: the one that popped it, until it
//! pushes it back. A pop hands out a `Token` for each node it took, which
//! can't be copied or forged, and only a push with that token gives the
//! node back (to the stack it came from: checked). Every other node is on
//! the stack, and its value is only read by the thread that pops it.
//!
//! Loom checks every interleaving of the models in `loom_tests`:
//!
//! ```text
//! RUSTFLAGS="--cfg loom" cargo test --release --lib lifo
//! ```

#![allow(unsafe_code)]

use std::{mem::MaybeUninit, sync::atomic::Ordering};

use arrayvec::ArrayVec;

#[cfg(loom)]
use loom::{
    cell::UnsafeCell,
    sync::atomic::{AtomicU32, AtomicU64},
};
#[cfg(not(loom))]
use std::sync::atomic::{AtomicU32, AtomicU64};

/// `std`'s `UnsafeCell` with the interface of loom's, which checks every
/// access in the models against the others.
#[cfg(not(loom))]
struct UnsafeCell<T>(std::cell::UnsafeCell<T>);

#[cfg(not(loom))]
impl<T> UnsafeCell<T> {
    fn new(value: T) -> UnsafeCell<T> {
        UnsafeCell(std::cell::UnsafeCell::new(value))
    }

    fn with_mut<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
        f(self.0.get())
    }
}

const INDEX_BITS: u32 = 24;
const INDEX_MASK: u64 = (1 << INDEX_BITS) - 1;
/// The index of no node: the end of the list.
const NIL: u32 = INDEX_MASK as u32;

fn index(top: u64) -> u32 {
    (top & INDEX_MASK) as u32
}

/// `index` as the new top, after `top`: with the next tag.
fn next_top(top: u64, index: u32) -> u64 {
    ((top >> INDEX_BITS).wrapping_add(1) << INDEX_BITS) | index as u64
}

struct Node<T> {
    /// The node below this one on the stack (`NIL` for none). Written only
    /// by the node's owner, before it pushes the node.
    next: AtomicU32,
    /// Initialized while the node is on the stack, or being pushed.
    value: UnsafeCell<MaybeUninit<T>>,
}

pub struct Stack<T> {
    /// Unique among all stacks, so that tokens of other stacks are caught.
    id: u32,
    /// The top node's index and the tag (see the module documentation).
    top: crossbeam_utils::CachePadded<AtomicU64>,
    nodes: Box<[Node<T>]>,
}

// SAFETY: a node's value is accessed only by the thread that owns the node
// (see the module documentation), and values move between threads, so
// T: Send.
unsafe impl<T: Send> Send for Stack<T> {}
// SAFETY: as for Send: shared access never reaches a value two at a time.
unsafe impl<T: Send> Sync for Stack<T> {}

/// Ownership of a node popped from a stack, to push it back with. Not
/// `Clone`, so it can't be pushed twice.
#[derive(Debug)]
pub struct Token {
    stack: u32,
    index: u32,
}

/// Source of stack IDs. Not part of the stack's synchronization, so
/// `std`'s even in the model.
static NEXT_STACK_ID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

impl<T> Stack<T> {
    /// A stack holding `values`, the first on top.
    ///
    /// # Panics
    ///
    /// If there are 2^24 - 1 values or more, or after 2^32 stacks.
    pub fn new(values: impl IntoIterator<Item = T>) -> Stack<T> {
        let nodes: Box<[Node<T>]> = values
            .into_iter()
            .map(|value| Node {
                next: AtomicU32::new(NIL),
                value: UnsafeCell::new(MaybeUninit::new(value)),
            })
            .collect();
        assert!(nodes.len() < NIL as usize, "too many values for a stack");
        for (i, node) in nodes.iter().enumerate() {
            let next = if i + 1 < nodes.len() {
                i as u32 + 1
            } else {
                NIL
            };
            node.next.store(next, Ordering::Relaxed);
        }
        let id = NEXT_STACK_ID
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .expect("too many stacks");
        let top = if nodes.is_empty() { NIL } else { 0 };
        Stack {
            id,
            top: crossbeam_utils::CachePadded::new(AtomicU64::new(top as u64)),
            nodes,
        }
    }

    /// Pop the top value, if any.
    pub fn pop(&self) -> Option<(Token, T)> {
        self.pop_many::<1>(1).pop()
    }

    /// Pop up to `max` values (at most `N`) with one CAS: the top first.
    pub fn pop_many<const N: usize>(&self, max: usize) -> ArrayVec<(Token, T), N> {
        let max = max.min(N);
        let mut taken = ArrayVec::<u32, N>::new();
        // Acquire: the values (and links) of the nodes on the stack were
        // written before they were pushed; every change of `top` is a CAS,
        // so this sees all of them
        let mut top = self.top.load(Ordering::Acquire);
        loop {
            taken.clear();
            let mut node = index(top);
            while node != NIL && taken.len() < max {
                taken.push(node);
                // stale if the stack changed since we read `top`: then the
                // CAS fails (indices are always valid, or `NIL`)
                node = self.nodes[node as usize].next.load(Ordering::Relaxed);
            }
            if taken.is_empty() {
                return ArrayVec::new();
            }
            match self.top.compare_exchange_weak(
                top,
                next_top(top, node),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(current) => top = current,
            }
        }
        taken
            .into_iter()
            .map(|index| {
                // SAFETY: the CAS took the node off the stack, so it's ours
                // alone now, and its value was initialized when pushed
                let value = self.nodes[index as usize]
                    .value
                    .with_mut(|value| unsafe { (*value).assume_init_read() });
                let token = Token {
                    stack: self.id,
                    index,
                };
                (token, value)
            })
            .collect()
    }

    /// Push a value back onto the node it was popped from.
    ///
    /// # Panics
    ///
    /// If the token is from another stack.
    pub fn push(&self, token: Token, value: T) {
        self.push_many(std::iter::once((token, value)));
    }

    /// Push values back onto the nodes they were popped from, with one
    /// CAS. The first ends up on top.
    ///
    /// # Panics
    ///
    /// If a token is from another stack. The items before it are then
    /// lost: their nodes never come back.
    pub fn push_many(&self, items: impl IntoIterator<Item = (Token, T)>) {
        // link the nodes into a list, the first item's on top
        let mut top_node = NIL;
        let mut previous = NIL;
        for (token, value) in items {
            assert_eq!(token.stack, self.id, "token of another stack");
            let node = &self.nodes[token.index as usize];
            // SAFETY: the token says we own the node, and it can't be
            // copied, so nobody else accesses it
            node.value.with_mut(|v| unsafe { (*v).write(value) });
            if previous == NIL {
                top_node = token.index;
            } else {
                self.nodes[previous as usize]
                    .next
                    .store(token.index, Ordering::Relaxed);
            }
            previous = token.index;
        }
        if top_node == NIL {
            return;
        }
        let bottom = &self.nodes[previous as usize];
        let mut top = self.top.load(Ordering::Relaxed);
        loop {
            bottom.next.store(index(top), Ordering::Relaxed);
            // Release: our values and links come before the nodes are on
            // the stack
            match self.top.compare_exchange_weak(
                top,
                next_top(top, top_node),
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(current) => top = current,
            }
        }
    }

    /// The number of values on the stack, when nobody pushes or pops (for
    /// tests).
    #[cfg(any(test, fuzzing))]
    pub fn len(&self) -> usize {
        let mut count = 0;
        let mut node = index(self.top.load(Ordering::Acquire));
        while node != NIL {
            count += 1;
            node = self.nodes[node as usize].next.load(Ordering::Relaxed);
        }
        count
    }
}

impl<T> Drop for Stack<T> {
    fn drop(&mut self) {
        let mut node = index(self.top.load(Ordering::Relaxed));
        while node != NIL {
            let n = &self.nodes[node as usize];
            // SAFETY: the node is on the stack, so its value is
            // initialized, and with `&mut self`, nobody else accesses it.
            // (Popped values are their owners' to drop.)
            n.value
                .with_mut(|value| unsafe { (*value).assume_init_drop() });
            node = n.next.load(Ordering::Relaxed);
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn last_in_first_out() {
        let stack = Stack::new([1, 2, 3]);
        let (a, one) = stack.pop().unwrap();
        let (b, two) = stack.pop().unwrap();
        assert_eq!((one, two), (1, 2));
        stack.push(b, 20);
        stack.push(a, 10);
        assert_eq!(stack.len(), 3);
        let all = stack.pop_many::<8>(8);
        assert_eq!(all.iter().map(|(_, v)| *v).collect::<Vec<_>>(), [10, 20, 3]);
        assert!(stack.pop().is_none());
        assert!(stack.pop_many::<4>(4).is_empty());
        // fewer than N
        stack.push_many(all);
        assert_eq!(stack.pop_many::<4>(2).len(), 2);
        assert_eq!(stack.pop_many::<4>(0).len(), 0);
        assert_eq!(stack.len(), 1);
    }

    #[test]
    fn many_at_once() {
        let stack = Stack::new(0..10);
        let taken = stack.pop_many::<4>(4);
        assert_eq!(
            taken.iter().map(|(_, v)| *v).collect::<Vec<_>>(),
            [0, 1, 2, 3]
        );
        assert_eq!(stack.len(), 6);
        // pushed back in another order: the first on top
        let mut taken: Vec<_> = taken.into_iter().collect();
        taken.reverse();
        stack.push_many(taken);
        let order: Vec<_> = std::iter::from_fn(|| stack.pop().map(|(_, v)| v)).collect();
        assert_eq!(order, [3, 2, 1, 0, 4, 5, 6, 7, 8, 9]);
        stack.push_many(std::iter::empty());
    }

    #[test]
    fn empty_stack() {
        let stack = Stack::<u8>::new([]);
        assert!(stack.pop().is_none());
    }

    #[test]
    #[should_panic(expected = "token of another stack")]
    fn tokens_of_other_stacks_are_rejected() {
        let a = Stack::new([1]);
        let b = Stack::new([2]);
        let (token, value) = a.pop().unwrap();
        b.push(token, value);
    }

    #[test]
    fn values_on_the_stack_are_dropped_with_it() {
        let marker = Arc::new(());
        let taken;
        {
            let stack = Stack::new((0..3).map(|_| marker.clone()));
            taken = stack.pop().unwrap().1;
            assert_eq!(Arc::strong_count(&marker), 4);
        }
        assert_eq!(Arc::strong_count(&marker), 2);
        drop(taken);
    }

    /// Threads popping and pushing single values and batches: no value is
    /// ever held twice, and all come back.
    #[test]
    fn concurrent_pops_and_pushes() {
        const VALUES: usize = 16;
        let stack = Stack::new((0..VALUES).map(Box::new));
        let held: Vec<_> = (0..VALUES)
            .map(|_| std::sync::atomic::AtomicBool::new(false))
            .collect();
        std::thread::scope(|s| {
            for t in 0..6 {
                let (stack, held) = (&stack, &held);
                s.spawn(move || {
                    // (far fewer under Miri, which interprets every step)
                    for round in 0..if cfg!(miri) { 200 } else { 50_000 } {
                        let taken: Vec<_> = if (t + round) % 3 == 0 {
                            stack.pop().into_iter().collect()
                        } else {
                            stack.pop_many::<3>(3).into_iter().collect()
                        };
                        for (_, v) in &taken {
                            assert!(!held[**v].swap(true, Ordering::Relaxed), "held twice");
                        }
                        for (_, v) in &taken {
                            held[**v].store(false, Ordering::Relaxed);
                        }
                        if round % 2 == 0 {
                            stack.push_many(taken);
                        } else {
                            for (token, v) in taken {
                                stack.push(token, v);
                            }
                        }
                    }
                });
            }
        });
        assert_eq!(stack.len(), VALUES);
        let mut all: Vec<_> = std::iter::from_fn(|| stack.pop().map(|(_, v)| *v)).collect();
        all.sort();
        assert_eq!(all, (0..VALUES).collect::<Vec<_>>());
    }
}

/// Every interleaving of a few threads popping and pushing (with a
/// preemption bound), with loom checking each access to the values against
/// the others.
#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::{sync::Arc, thread};

    fn model(f: impl Fn() + Sync + Send + 'static) {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(3);
        builder.check(f);
    }

    /// Each thread pops what it can (one, or a batch), changes the values,
    /// and pushes them back (one by one, or as a batch). At the end, every
    /// value is on the stack once, with every thread's changes.
    fn threads(values: usize, workers: &'static [(bool, bool)]) {
        model(move || {
            let stack = Arc::new(Stack::new((0..values).map(|i| vec![i])));
            let handles: Vec<_> = workers
                .iter()
                .map(|&(batch_pop, batch_push)| {
                    let stack = stack.clone();
                    thread::spawn(move || {
                        let mut taken: Vec<_> = if batch_pop {
                            stack.pop_many::<2>(2).into_iter().collect()
                        } else {
                            stack.pop().into_iter().collect()
                        };
                        let count = taken.len();
                        for (_, v) in &mut taken {
                            v.push(usize::MAX);
                        }
                        if batch_push {
                            stack.push_many(taken);
                        } else {
                            for (token, v) in taken {
                                stack.push(token, v);
                            }
                        }
                        count
                    })
                })
                .collect();
            let changes: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
            let mut all: Vec<_> = std::iter::from_fn(|| stack.pop().map(|(_, v)| v)).collect();
            assert_eq!(all.len(), values, "values lost or duplicated");
            assert_eq!(all.iter().map(|v| v.len() - 1).sum::<usize>(), changes);
            all.sort();
            for (i, v) in all.iter().enumerate() {
                assert_eq!(v[0], i);
            }
        });
    }

    /// The classic ABA: a pop reads A and the node after it, B; meanwhile
    /// A and B are popped by two others, and A pushed back. Without the
    /// tag, the first pop would then set the top to B, which isn't on the
    /// stack.
    #[test]
    fn aba() {
        threads(3, &[(false, false), (false, false), (false, false)]);
    }

    #[test]
    fn batches_against_singles() {
        threads(2, &[(true, true), (false, false)]);
    }

    #[test]
    fn more_threads_than_values() {
        threads(1, &[(false, false), (true, true), (false, false)]);
    }
}
