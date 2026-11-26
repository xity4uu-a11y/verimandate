import { describe, expect, it } from 'vitest';
import { computeTaintGraphLayout, NODE_HEIGHT, NODE_WIDTH } from '../lib/graphLayout';
import type { TaintGraph } from '../types/api';

describe('computeTaintGraphLayout', () => {
  it('returns safe default dimensions for empty graphs', () => {
    const layout = computeTaintGraphLayout({ nodes: [], edges: [] });
    expect(layout.nodes).toHaveLength(0);
    expect(layout.edges).toHaveLength(0);
    expect(layout.width).toBeGreaterThan(0);
    expect(layout.height).toBeGreaterThan(0);
  });

  it('lays out branching provenance DAG without overlapping bounding boxes', () => {
    const graph: TaintGraph = {
      nodes: [
        { id: 'n1', label: 'mandate.verify', kind: 'mandate_loaded', taint: [], verdict: 'info', seq: 1 },
        { id: 'n2', label: 'web.fetch', kind: 'tool_call', taint: ['UNTRUSTED_WEB'], verdict: 'allow', seq: 2 },
        { id: 'n3', label: 'http.post', kind: 'tool_call', taint: ['UNTRUSTED_WEB'], verdict: 'deny', seq: 3 },
        { id: 'n4', label: 'stripe.refund', kind: 'human_cosign', taint: ['UNTRUSTED_WEB'], verdict: 'cosigned_allow', seq: 4 }
      ],
      edges: [
        { from: 'n1', to: 'n2', label: 'init', blocked: false },
        { from: 'n2', to: 'n3', label: 'exfil blocked', blocked: true },
        { from: 'n2', to: 'n4', label: 'co-signed', blocked: false }
      ]
    };

    const layout = computeTaintGraphLayout(graph);
    expect(layout.nodes).toHaveLength(4);
    expect(layout.edges).toHaveLength(3);

    const byId = new Map(layout.nodes.map((n) => [n.node.id, n]));
    expect(byId.get('n1')!.layer).toBe(0);
    expect(byId.get('n2')!.layer).toBe(1);
    expect(byId.get('n3')!.layer).toBe(2);
    expect(byId.get('n4')!.layer).toBe(2);
    expect(byId.get('n3')!.x).toBeGreaterThan(byId.get('n2')!.x);

    // Verify no node overlap
    for (let i = 0; i < layout.nodes.length; i += 1) {
      for (let j = i + 1; j < layout.nodes.length; j += 1) {
        const a = layout.nodes[i];
        const b = layout.nodes[j];
        const overlapsX = a.x < b.x + NODE_WIDTH && a.x + NODE_WIDTH > b.x;
        const overlapsY = a.y < b.y + NODE_HEIGHT && a.y + NODE_HEIGHT > b.y;
        expect(overlapsX && overlapsY).toBe(false);
      }
    }

    // Verify semantic edge styles and Bezier path syntax
    const blockedEdge = layout.edges.find((e) => e.edge.to === 'n3')!;
    const cosignedEdge = layout.edges.find((e) => e.edge.to === 'n4')!;
    expect(blockedEdge.styleKind).toBe('blocked');
    expect(cosignedEdge.styleKind).toBe('cosigned');
    expect(blockedEdge.path.startsWith('M ')).toBe(true);
    expect(blockedEdge.path).toContain(' C ');
  });

  it('handles cyclic graphs and dangling edge references cleanly without crashing', () => {
    const graph: TaintGraph = {
      nodes: [
        { id: 'a', label: 'node-a', kind: 'tool_call', taint: [], verdict: 'allow', seq: 1 },
        { id: 'b', label: 'node-b', kind: 'tool_call', taint: [], verdict: 'allow', seq: 2 }
      ],
      edges: [
        { from: 'a', to: 'b', label: 'fwd', blocked: false },
        { from: 'b', to: 'a', label: 'back', blocked: false },
        { from: 'a', to: 'missing', label: 'ignore', blocked: false }
      ]
    };

    const layout = computeTaintGraphLayout(graph);
    expect(layout.nodes).toHaveLength(2);
    expect(layout.edges).toHaveLength(2);
  });
});
