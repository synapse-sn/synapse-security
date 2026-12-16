import { mount } from "svelte";
import "./app.css";
import App from "./App.svelte";

const target = document.getElementById("app");
if (!target) {
  throw new Error("앱 마운트 대상(#app)을 찾을 수 없습니다.");
}

const app = mount(App, { target });
export default app;
