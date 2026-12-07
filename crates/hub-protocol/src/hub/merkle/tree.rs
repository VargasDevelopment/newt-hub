//! Owned proof generation. The wire verifier lives in the allocation-free crate module.
use std::vec::Vec;

use crate::merkle::{EMPTY, Hash, Root, node, split};

pub(super) struct Tree {
    root: Root,
    // Postorder makes every subtree a contiguous slice ending in its root.
    nodes: Vec<Hash>,
}

impl Tree {
    pub(super) fn new(count: u32, mut leaves: impl Iterator<Item = Hash>) -> Option<Self> {
        let mut nodes = Vec::new();
        let hash = if count == 0 {
            EMPTY
        } else {
            build(count, &mut leaves, &mut nodes)?
        };
        leaves.next().is_none().then_some(Self {
            root: Root { count, hash },
            nodes,
        })
    }

    pub(super) fn root(&self) -> Root {
        self.root
    }

    pub(super) fn proof(&self, start: u32, end: u32) -> Vec<Hash> {
        let mut proof = Vec::new();
        collect(&self.nodes, 0, self.root.count, start, end, &mut proof);
        proof
    }
}

fn build(
    size: u32,
    leaves: &mut impl Iterator<Item = Hash>,
    nodes: &mut Vec<Hash>,
) -> Option<Hash> {
    let hash = if size == 1 {
        leaves.next()?
    } else {
        let left = split(size);
        let l = build(left, leaves, nodes)?;
        let r = build(size - left, leaves, nodes)?;
        node(&l, &r)
    };
    nodes.push(hash);
    Some(hash)
}

fn collect(nodes: &[Hash], offset: u32, size: u32, start: u32, end: u32, out: &mut Vec<Hash>) {
    if offset >= end || offset + size <= start {
        out.push(nodes[nodes.len() - 1]);
    } else if size > 1 {
        let left = split(size);
        let (l, rest) = nodes.split_at(2 * left as usize - 1);
        collect(l, offset, left, start, end, out);
        collect(
            &rest[..rest.len() - 1],
            offset + left,
            size - left,
            start,
            end,
            out,
        );
    }
}
