import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import App from "./App";
import { BansekiProvider } from "./components/BansekiProvider";
import "./styles/app.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <BrowserRouter>
      <BansekiProvider>
        <App />
      </BansekiProvider>
    </BrowserRouter>
  </StrictMode>,
);
