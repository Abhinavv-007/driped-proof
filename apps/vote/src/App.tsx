import { createBrowserRouter, RouterProvider } from "react-router";
import { SiteFrame } from "./components";
import {
  ElectionPage,
  HomePage,
  NotFoundPage,
  OrganizerPage,
  ResultsPage,
  TrusteePage,
  VerifyPage,
  VotePage
} from "./pages";
import { AppProviders } from "./state";

const router = createBrowserRouter([
  {
    path: "/",
    element: <SiteFrame />,
    children: [
      { index: true, element: <HomePage /> },
      { path: "organize", element: <OrganizerPage /> },
      { path: "trustee/:id", element: <TrusteePage /> },
      { path: "e/:id", element: <ElectionPage /> },
      { path: "e/:id/vote", element: <VotePage /> },
      { path: "e/:id/verify", element: <VerifyPage /> },
      { path: "e/:id/results", element: <ResultsPage /> },
      { path: "*", element: <NotFoundPage /> }
    ]
  }
]);

export function App() {
  return (
    <AppProviders>
      <RouterProvider router={router} />
    </AppProviders>
  );
}
