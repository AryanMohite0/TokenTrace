import React from "react";
import { createRoot } from "react-dom/client";
import "./styles/tokens.css";
import "./styles/global.css";
import "./styles/components.css";
import "./styles/animations.css";
import "./styles/responsive.css";
import { App } from "./App.jsx";

const mountNode = document.getElementById("root");
if (mountNode) {
  createRoot(mountNode).render(
    <React.StrictMode>
      <App />
    </React.StrictMode>
  );
}

