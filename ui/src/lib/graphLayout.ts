import type { TaintGraph, TaintGraphEdge, TaintGraphNode } from '../types/api';

export const NODE_WIDTH = 228;
export const NODE_HEIGHT = 96;
export const COL_GAP = 92;
export const ROW_GAP = 32;
export const GRAPH_PADDING = 36;

export interface PositionedNode {
  node: TaintGraphNode;
  layer: number;
  row: number;
  x: number;
  y: number;
  width: number;
  height: number;
}

export type EdgeStyleKind = 'blocked' | 'cosigned' | 'tainted' | 'normal';

export interface PositionedEdge {
  edge: TaintGraphEdge;
  id: string;
  path: string;
  labelX: number;
  labelY: number;
  styleKind: EdgeStyleKind;
}

export interface TaintGraphLayout {
  nodes: PositionedNode[];
  edges: PositionedEdge[];
  width: number;
  height: number;
}

export function computeTaintGraphLayout(graph: TaintGraph): TaintGraphLayout {
  if (!graph || graph.nodes.length === 0) {
    return {
      nodes: [],
      edges: [],
      width: 640,
      height: 260
    };
  }

  const nodeMap = new Map<string, TaintGraphNode>();
  for (const node of graph.nodes) {
    nodeMap.set(node.id, node);
  }

  // Deduplicate edges referencing existing nodes
  const validEdges = graph.edges.filter(
    (edge) => nodeMap.has(edge.from) && nodeMap.has(edge.to) && edge.from !== edge.to
  );

  // Build adjacency and in-degree maps
  const outgoing = new Map<string, string[]>();
  const incoming = new Map<string, string[]>();
  const inDegree = new Map<string, number>();

  for (const node of graph.nodes) {
    outgoing.set(node.id, []);
    incoming.set(node.id, []);
    inDegree.set(node.id, 0);
  }

  for (const edge of validEdges) {
    outgoing.get(edge.from)?.push(edge.to);
    incoming.get(edge.to)?.push(edge.from);
    inDegree.set(edge.to, (inDegree.get(edge.to) ?? 0) + 1);
  }

  // Longest-path layer assignment via Kahn's topological traversal
  const layerMap = new Map<string, number>();
  const sortedBySeq = [...graph.nodes].sort((a, b) => a.seq - b.seq);
  const queue: string[] = [];

  for (const node of sortedBySeq) {
    if ((inDegree.get(node.id) ?? 0) === 0) {
      queue.push(node.id);
      layerMap.set(node.id, 0);
    }
  }

  const visited = new Set<string>();
  while (queue.length > 0) {
    const currentId = queue.shift()!;
    visited.add(currentId);
    const currentLayer = layerMap.get(currentId) ?? 0;

    for (const nextId of outgoing.get(currentId) ?? []) {
      const candidateLayer = currentLayer + 1;
      const existingLayer = layerMap.get(nextId) ?? 0;
      if (candidateLayer > existingLayer) {
        layerMap.set(nextId, candidateLayer);
      }
      const remaining = (inDegree.get(nextId) ?? 1) - 1;
      inDegree.set(nextId, remaining);
      if (remaining === 0) {
        queue.push(nextId);
      }
    }
  }

  // Handle any cycle fallback cleanly by placing unvisited nodes sequentially by seq
  for (const node of sortedBySeq) {
    if (!visited.has(node.id)) {
      const parents = incoming.get(node.id) ?? [];
      let maxParent = -1;
      for (const p of parents) {
        const pl = layerMap.get(p);
        if (pl !== undefined && pl > maxParent) {
          maxParent = pl;
        }
      }
      layerMap.set(node.id, maxParent + 1);
    }
  }

  // Group nodes by layer
  const layers = new Map<number, TaintGraphNode[]>();
  let maxLayer = 0;
  for (const node of sortedBySeq) {
    const layer = layerMap.get(node.id) ?? 0;
    if (layer > maxLayer) {
      maxLayer = layer;
    }
    const bucket = layers.get(layer) ?? [];
    bucket.push(node);
    layers.set(layer, bucket);
  }

  // Order within each layer using parent row barycenter (tie-break by seq)
  const rowMap = new Map<string, number>();
  let maxRowsInAnyLayer = 1;

  for (let l = 0; l <= maxLayer; l += 1) {
    const bucket = layers.get(l) ?? [];
    bucket.sort((a, b) => {
      if (l > 0) {
        const parentsA = (incoming.get(a.id) ?? [])
          .map((id) => rowMap.get(id))
          .filter((v): v is number => v !== undefined);
        const parentsB = (incoming.get(b.id) ?? [])
          .map((id) => rowMap.get(id))
          .filter((v): v is number => v !== undefined);

        const baryA =
          parentsA.length > 0
            ? parentsA.reduce((acc, v) => acc + v, 0) / parentsA.length
            : Number.POSITIVE_INFINITY;
        const baryB =
          parentsB.length > 0
            ? parentsB.reduce((acc, v) => acc + v, 0) / parentsB.length
            : Number.POSITIVE_INFINITY;

        if (baryA !== baryB) {
          return baryA - baryB;
        }
      }
      return a.seq - b.seq;
    });

    bucket.forEach((node, index) => {
      rowMap.set(node.id, index);
    });

    if (bucket.length > maxRowsInAnyLayer) {
      maxRowsInAnyLayer = bucket.length;
    }
  }

  const contentHeight =
    maxRowsInAnyLayer * NODE_HEIGHT + Math.max(0, maxRowsInAnyLayer - 1) * ROW_GAP;
  const totalHeight = Math.max(280, contentHeight + GRAPH_PADDING * 2);
  const totalWidth =
    (maxLayer + 1) * NODE_WIDTH + maxLayer * COL_GAP + GRAPH_PADDING * 2;

  const positionedNodes: PositionedNode[] = [];
  const positionedById = new Map<string, PositionedNode>();

  for (let l = 0; l <= maxLayer; l += 1) {
    const bucket = layers.get(l) ?? [];
    const layerHeight =
      bucket.length * NODE_HEIGHT + Math.max(0, bucket.length - 1) * ROW_GAP;
    const verticalOffset = (totalHeight - layerHeight) / 2;

    bucket.forEach((node, rowIndex) => {
      const x = GRAPH_PADDING + l * (NODE_WIDTH + COL_GAP);
      const y = verticalOffset + rowIndex * (NODE_HEIGHT + ROW_GAP);
      const item: PositionedNode = {
        node,
        layer: l,
        row: rowIndex,
        x,
        y,
        width: NODE_WIDTH,
        height: NODE_HEIGHT
      };
      positionedNodes.push(item);
      positionedById.set(node.id, item);
    });
  }

  const positionedEdges: PositionedEdge[] = validEdges.map((edge, idx) => {
    const source = positionedById.get(edge.from)!;
    const target = positionedById.get(edge.to)!;

    let path: string;
    let labelX: number;
    let labelY: number;

    if (target.x > source.x) {
      const x1 = source.x + source.width;
      const y1 = source.y + source.height / 2;
      const x2 = target.x;
      const y2 = target.y + target.height / 2;
      const dx = Math.max(40, (x2 - x1) * 0.48);

      path = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
      labelX = (x1 + x2) / 2;
      labelY = (y1 + y2) / 2 - 10;
    } else {
      // Same column or backward arc: route cleanly above
      const x1 = source.x + source.width / 2;
      const y1 = source.y;
      const x2 = target.x + target.width / 2;
      const y2 = target.y;
      const arcY = Math.min(y1, y2) - 44;

      path = `M ${x1} ${y1} C ${x1} ${arcY}, ${x2} ${arcY}, ${x2} ${y2}`;
      labelX = (x1 + x2) / 2;
      labelY = arcY + 6;
    }

    let styleKind: EdgeStyleKind = 'normal';
    if (edge.blocked || target.node.verdict === 'deny' || target.node.verdict === 'cosigned_deny') {
      styleKind = 'blocked';
    } else if (target.node.verdict === 'cosigned_allow') {
      styleKind = 'cosigned';
    } else if (target.node.taint.length > 0 || source.node.taint.length > 0) {
      styleKind = 'tainted';
    }

    return {
      edge,
      id: `${edge.from}->${edge.to}#${idx}`,
      path,
      labelX,
      labelY,
      styleKind
    };
  });

  return {
    nodes: positionedNodes,
    edges: positionedEdges,
    width: totalWidth,
    height: totalHeight
  };
}
