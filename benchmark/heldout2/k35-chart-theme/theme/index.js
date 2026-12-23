export const palette = { calm: ["#4c6a92", "#7a9e9f"], vivid: ["#d1495b", "#edae49"], print: ["#222222", "#888888"] };

export function applyTheme(chart, colours) {
  chart.options.colours = colours;
  chart.update();
}
