import { Link } from "react-router";
import { EmptyState } from "@/components/ui/empty";

export function NotFoundPage() {
  return (
    <EmptyState action={<Link to="/" className="text-brand underline">Go to resources</Link>}>
      There is no page at this address.
    </EmptyState>
  );
}
