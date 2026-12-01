import { describe, expect, it, vi } from "vitest";
import { computeProductStats, computeRecentDocs, savedSlugsOncePerProduct } from "./content-stats";
import type { NavProduct } from "./nav-api";

const PRODUCTS: NavProduct[] = [
  {
    key: "jex3-0",
    label: "Jex3.0",
    icon: "layers",
    minRole: "user",
    items: [
      { slug: "overview", label: "Overview" },
      { slug: "get-started", label: "Get started" },
      { slug: "faq", label: "FAQ" },
    ],
  },
  {
    key: "coach",
    label: "Coach",
    icon: "person",
    minRole: "user",
    items: [
      { slug: "", label: "Overview" },
      { slug: "workflow", label: "Workflow" },
      { slug: "faq", label: "FAQ" },
    ],
  },
];

const SAVED: Record<string, string[]> = {
  "jex3-0": ["overview", "faq"],
  coach: ["workflow"],
};

function fakeBackend() {
  return vi.fn(async (productKey: string, slugs: string[]) => {
    const saved = new Set(SAVED[productKey] ?? []);
    return new Set(slugs.filter((s) => saved.has(s)));
  });
}

describe("savedSlugsOncePerProduct", () => {
  it("asks the backend once per product when the Overview computes stats and recent docs together", async () => {
    const backend = fakeBackend();
    const fetchSaved = savedSlugsOncePerProduct(PRODUCTS, backend);

    await Promise.all([
      computeProductStats(PRODUCTS, fetchSaved),
      computeRecentDocs(PRODUCTS, 6, fetchSaved),
    ]);

    expect(backend).toHaveBeenCalledTimes(PRODUCTS.length);
    expect(backend.mock.calls.map(([key]) => key).sort()).toEqual(["coach", "jex3-0"]);
  });

  it("asks about every slug of the product, so a later narrower call still gets a correct answer", async () => {
    const backend = fakeBackend();
    const fetchSaved = savedSlugsOncePerProduct(PRODUCTS, backend);

    const narrow = await fetchSaved("jex3-0", ["faq"]);

    expect(backend).toHaveBeenCalledWith("jex3-0", ["overview", "get-started", "faq"]);
    expect(narrow.has("faq")).toBe(true);
  });

  it("produces the same stats and rows as asking separately", async () => {
    const shared = savedSlugsOncePerProduct(PRODUCTS, fakeBackend());

    const [stats, docs] = await Promise.all([
      computeProductStats(PRODUCTS, shared),
      computeRecentDocs(PRODUCTS, 6, shared),
    ]);
    const [separateStats, separateDocs] = await Promise.all([
      computeProductStats(PRODUCTS, fakeBackend()),
      computeRecentDocs(PRODUCTS, 6, fakeBackend()),
    ]);

    expect(stats).toEqual(separateStats);
    expect(docs).toEqual(separateDocs);
    expect(stats.map((s) => s.value)).toEqual(["2 / 3", "1 / 3"]);
  });

  it("does not cache a failure into the next load", async () => {
    const failing = vi.fn(async () => {
      throw new Error("down");
    });
    await expect(computeProductStats(PRODUCTS, savedSlugsOncePerProduct(PRODUCTS, failing))).rejects.toThrow("down");

    // A retry builds a fresh fetcher (useProductStats does, per load), so it asks again.
    const backend = fakeBackend();
    await computeProductStats(PRODUCTS, savedSlugsOncePerProduct(PRODUCTS, backend));
    expect(backend).toHaveBeenCalledTimes(PRODUCTS.length);
  });
});
