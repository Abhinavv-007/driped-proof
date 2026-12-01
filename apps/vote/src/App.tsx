import { createBrowserRouter, RouterProvider } from "react-router";
import { lazy, Suspense, type ReactNode } from "react";
import { Eyebrow, SiteFrame } from "./components";
import { AppProviders } from "./state";

const HomePage = lazy(() =>
  import("./pages/HomePage").then(({ HomePage }) => ({ default: HomePage }))
);
const OrganizerPage = lazy(() =>
  import("./pages/OrganizerPage").then(({ OrganizerPage }) => ({ default: OrganizerPage }))
);
const TrusteePage = lazy(() =>
  import("./pages/TrusteePage").then(({ TrusteePage }) => ({ default: TrusteePage }))
);
const ElectionPage = lazy(() =>
  import("./pages/ElectionPage").then(({ ElectionPage }) => ({ default: ElectionPage }))
);
const VotePage = lazy(() =>
  import("./pages/VotePage").then(({ VotePage }) => ({ default: VotePage }))
);
const VerifyPage = lazy(() =>
  import("./pages/VerifyPage").then(({ VerifyPage }) => ({ default: VerifyPage }))
);
const ResultsPage = lazy(() =>
  import("./pages/ResultsPage").then(({ ResultsPage }) => ({ default: ResultsPage }))
);
const NotFoundPage = lazy(() =>
  import("./pages/NotFoundPage").then(({ NotFoundPage }) => ({ default: NotFoundPage }))
);

function RouteFallback() {
  return (
    <main className="content-page route-fallback" role="status" aria-live="polite">
      <span className="route-loading-mark" aria-hidden="true" />
      <Eyebrow>GLASS BALLOT / LOADING</Eyebrow>
      <h1 className="display">Preparing your private view…</h1>
    </main>
  );
}

function LazyRoute({ children }: { children: ReactNode }) {
  return <Suspense fallback={<RouteFallback />}>{children}</Suspense>;
}

const router = createBrowserRouter(
  [
    {
      path: "/",
      element: <SiteFrame />,
      children: [
        {
          index: true,
          element: (
            <LazyRoute>
              <HomePage />
            </LazyRoute>
          )
        },
        {
          path: "organize",
          element: (
            <LazyRoute>
              <OrganizerPage />
            </LazyRoute>
          )
        },
        {
          path: "trustee/:id",
          element: (
            <LazyRoute>
              <TrusteePage />
            </LazyRoute>
          )
        },
        {
          path: "e/:id",
          element: (
            <LazyRoute>
              <ElectionPage />
            </LazyRoute>
          )
        },
        {
          path: "e/:id/vote",
          element: (
            <LazyRoute>
              <VotePage />
            </LazyRoute>
          )
        },
        {
          path: "e/:id/verify",
          element: (
            <LazyRoute>
              <VerifyPage />
            </LazyRoute>
          )
        },
        {
          path: "e/:id/results",
          element: (
            <LazyRoute>
              <ResultsPage />
            </LazyRoute>
          )
        },
        {
          path: "*",
          element: (
            <LazyRoute>
              <NotFoundPage />
            </LazyRoute>
          )
        }
      ]
    }
  ],
  { basename: import.meta.env.BASE_URL.replace(/\/+$/, "") || "/" }
);

export function App() {
  return (
    <AppProviders>
      <RouterProvider router={router} />
    </AppProviders>
  );
}
