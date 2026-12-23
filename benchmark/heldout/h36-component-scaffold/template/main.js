import clsx from "clsx";

class MyComponent extends HTMLElement {
  connectedCallback() {
    this.className = clsx("box", this.hasAttribute("wide") && "wide");
    this.textContent = "Hello";
  }
}
customElements.define("my-component", MyComponent);
