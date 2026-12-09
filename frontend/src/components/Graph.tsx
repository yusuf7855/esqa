import { useEffect, useRef } from "react";
import cytoscape, { type Core, type ElementDefinition } from "cytoscape";

export interface GraphNode {
  id: string;
  label: string;
  color?: string;
  border?: string;
  size?: number;
  shape?: "round-rectangle" | "ellipse" | "diamond" | "hexagon";
  tooltip?: string;
  faded?: boolean;
}

export interface GraphEdge {
  id?: string;
  source: string;
  target: string;
  width?: number;
  color?: string;
  label?: string;
  dashed?: boolean;
}

/** Thin wrapper around Cytoscape with a dark theme and breadth-first / cose layouts. */
export function Graph({ nodes, edges, height = 520, layout = "cose", onSelect, selected }: {
  nodes: GraphNode[]; edges: GraphEdge[]; height?: number; layout?: "cose" | "breadthfirst" | "circle" | "concentric";
  onSelect?: (id: string | null) => void; selected?: string | null;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const cy = useRef<Core | null>(null);
  const tip = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!ref.current) return;
    const ids = new Set(nodes.map((n) => n.id));
    const els: ElementDefinition[] = [
      ...nodes.map((n) => ({
        data: { id: n.id, label: n.label, color: n.color ?? "#21283b", border: n.border ?? "#3a4357", size: n.size ?? 28,
          shape: n.shape ?? "round-rectangle", tooltip: n.tooltip ?? n.label },
        classes: n.faded ? "faded" : "",
      })),
      ...edges.filter((e) => ids.has(e.source) && ids.has(e.target)).map((e, i) => ({
        data: { id: e.id ?? `e${i}`, source: e.source, target: e.target, width: e.width ?? 1.2, color: e.color ?? "#4b5568", label: e.label ?? "" },
        classes: e.dashed ? "dashed" : "",
      })),
    ];
    const inst = cytoscape({
      container: ref.current,
      elements: els,
      wheelSensitivity: 0.25,
      minZoom: 0.2,
      maxZoom: 3,
      style: [
        { selector: "node", style: {
          "background-color": "data(color)", "border-color": "data(border)", "border-width": 1.5, shape: "data(shape)" as never,
          label: "data(label)", color: "#e6edf3", "font-size": 11, "font-family": "Inter, system-ui, sans-serif",
          "text-valign": "center", "text-halign": "center", width: "label", height: "data(size)", padding: "8px",
          "text-wrap": "none",
        } },
        { selector: "node.faded", style: { opacity: 0.45 } },
        { selector: "node:selected", style: { "border-color": "#58a6ff", "border-width": 2.5 } },
        { selector: "edge", style: {
          width: "data(width)", "line-color": "data(color)", "target-arrow-color": "data(color)", "target-arrow-shape": "triangle",
          "arrow-scale": 0.8, "curve-style": "bezier", label: "data(label)", "font-size": 9, color: "#8b949e",
          "text-background-color": "#161b22", "text-background-opacity": 1, "text-background-padding": "2px",
        } },
        { selector: "edge.dashed", style: { "line-style": "dashed" } },
        { selector: ".dim", style: { opacity: 0.12 } },
        { selector: "edge.hl", style: { "line-color": "#58a6ff", "target-arrow-color": "#58a6ff", width: 2.2, "z-index": 9 } },
      ],
      layout: layout === "breadthfirst"
        ? { name: "breadthfirst", directed: true, spacingFactor: 1.15, padding: 20 }
        : layout === "circle" ? { name: "circle", padding: 20 }
        : layout === "concentric" ? { name: "concentric", padding: 20, minNodeSpacing: 18 }
        : { name: "cose", animate: false, padding: 30, nodeRepulsion: () => 22000, idealEdgeLength: () => 110, nodeOverlap: 40, componentSpacing: 80, gravity: 0.6, numIter: 2500, randomize: false, nodeDimensionsIncludeLabels: true } as never,
    });
    const highlight = (id: string | null) => {
      inst.elements().removeClass("dim hl");
      if (!id) return;
      const n = inst.getElementById(id);
      if (n.empty()) return;
      const hood = n.closedNeighborhood();
      inst.elements().not(hood).addClass("dim");
      n.connectedEdges().addClass("hl");
    };
    inst.on("tap", "node", (e) => { highlight(e.target.id()); onSelect?.(e.target.id()); });
    inst.on("tap", (e) => { if (e.target === inst) { highlight(null); onSelect?.(null); } });
    inst.on("mouseover", "node", (e) => {
      if (!tip.current) return;
      tip.current.textContent = e.target.data("tooltip");
      tip.current.style.display = "block";
    });
    inst.on("mousemove", (e) => {
      if (!tip.current) return;
      tip.current.style.left = `${e.renderedPosition.x + 14}px`;
      tip.current.style.top = `${e.renderedPosition.y + 14}px`;
    });
    inst.on("mouseout", "node", () => { if (tip.current) tip.current.style.display = "none"; });
    cy.current = inst;
    if (selected) highlight(selected);
    return () => inst.destroy();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [nodes, edges, layout]);

  return (
    <div className="relative overflow-hidden rounded-lg border border-line bg-page" style={{ height }}>
      <div ref={ref} className="h-full w-full" />
      <div ref={tip} className="pointer-events-none absolute z-10 hidden max-w-[320px] whitespace-pre-line rounded-md border border-line-strong bg-[#1c2230] px-2.5 py-1.5 text-[12px] text-ink shadow-lg" />
      <div className="absolute bottom-2 right-2 flex gap-1">
        <button className="btn px-2 py-1 text-[12px]" onClick={() => cy.current?.fit(undefined, 24)}>Sığdır</button>
        <button className="btn px-2 py-1 text-[12px]" onClick={() => cy.current?.zoom(cy.current.zoom() * 1.2)}>+</button>
        <button className="btn px-2 py-1 text-[12px]" onClick={() => cy.current?.zoom(cy.current.zoom() / 1.2)}>−</button>
      </div>
    </div>
  );
}
