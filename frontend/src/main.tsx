import { createRoot } from "react-dom/client";
import { App } from "./app";
import { takeLaunch } from "./api";
import "./styles.css";

let launch = takeLaunch();
const root = document.getElementById("root");
if (!root) throw new Error("Missing application root");
function consumeLaunch() {
  const value = launch;
  launch = null;
  return value;
}
createRoot(root).render(<App consumeLaunch={consumeLaunch} />);
