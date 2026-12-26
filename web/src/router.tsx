import { createBrowserRouter } from "react-router";
import { AppShell } from "@/components/layout/shell";
import { NotFoundPage } from "@/pages/not-found";
import { ResourcesPage } from "@/pages/resources";

// Routes. The server answers index.html for each path in SPARoutes
// (internal/server/webui.go); keep the two lists in step.
export const router = createBrowserRouter([
  {
    element: <AppShell />,
    // Shown while a lazily loaded page's code arrives on first load.
    hydrateFallbackElement: <div className="h-full" aria-busy="true" />,
    children: [
      { index: true, element: <ResourcesPage /> },
      { path: "resources", element: <ResourcesPage /> },
      {
        path: "resources/:id",
        lazy: async () => ({ Component: (await import("@/pages/resource")).ResourcePage }),
      },
      {
        path: "unexplained",
        lazy: async () => ({ Component: (await import("@/pages/unexplained")).UnexplainedPage }),
      },
      { path: "*", element: <NotFoundPage /> },
    ],
  },
]);
