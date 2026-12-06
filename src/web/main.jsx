import React from "react";
import { createRoot } from "react-dom/client";
import "@panel/styles/tokens.css";
import "@panel/styles/global.css";
import "@panel/styles/components.css";
import "@panel/styles/animations.css";
import "@panel/styles/responsive.css";
import { WebShowcaseApp } from "./WebShowcaseApp.jsx";

const mountNode = document.getElementById("root");
if (mountNode) {
  createRoot(mountNode).render(
    <React.StrictMode>
      <WebShowcaseApp />
    </React.StrictMode>
  );
}

