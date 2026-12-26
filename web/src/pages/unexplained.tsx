// Stub for Step B: the Unexplained page (reason chips, table, why each row
// is there). The data is ready: unexplainedQuery in api/queries.ts, URL
// state from useUnexplainedParams in lib/url.ts.
import { SectionCard } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty";

export function UnexplainedPage() {
  return (
    <>
      <h1 className="text-lg font-semibold">Unexplained</h1>
      <SectionCard title="Unexplained changes" description="Changes nobody can explain, and why.">
        <EmptyState>This page is coming next.</EmptyState>
      </SectionCard>
    </>
  );
}
