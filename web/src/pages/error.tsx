import { useState } from "react";
import { ApiError, setToken } from "@/api/client";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { useQueryClient } from "@tanstack/react-query";

// ErrorState says what went wrong and what to do. A 401 asks for the API
// token of a server that runs with several orgs.
export function ErrorState({ error, retry }: { error: unknown; retry?: () => void }) {
  const qc = useQueryClient();
  const [token, setTokenText] = useState("");
  if (error instanceof ApiError && error.status === 401) {
    return (
      <EmptyState
        tone="error"
        action={
          <form
            className="mt-2 flex w-full max-w-sm gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              setToken(token.trim() || null);
              void qc.invalidateQueries();
            }}
          >
            <Input type="password" autoComplete="off" placeholder="API token" value={token} onChange={(e) => setTokenText(e.target.value)} aria-label="API token" />
            <Button type="submit" variant="default">
              Use
            </Button>
          </form>
        }
      >
        This server needs an API token. Paste yours; it is kept in this tab only.
      </EmptyState>
    );
  }
  const msg = error instanceof Error ? error.message : "Unknown error";
  return (
    <EmptyState
      tone="error"
      action={
        retry ? (
          <Button size="sm" onClick={retry}>
            Try again
          </Button>
        ) : null
      }
    >
      Could not load this: {msg}.
    </EmptyState>
  );
}
