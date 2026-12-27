// Pip, the blue dragon: inline SVG in a minimal ink style, built with
// DOM calls like everything else. States: idle, wave (requests are
// waiting), sleepy (empty states), droopy (live feed down), sudo
// (shield up on a sudo approval).

import { h, svg } from "./dom.js";

/** @typedef {"idle" | "wave" | "sleepy" | "droopy" | "sudo"} MascotState */

const INK = "#101318";

// One cached node per slot: re-renders reuse the same element instead
// of recreating it, so the CSS animation (bob/blink/wave) keeps its
// phase instead of restarting on every render. Slots distinguish
// mascots that are on screen at the same time (brand vs hero); the
// state is part of the key so a state change swaps in that state's
// node, whose phase main.js carries over.
const cache = new Map();

/**
 * @param {MascotState} [state]
 * @param {string} [label]
 * @param {string} [slot] cache slot for mascots shown simultaneously
 * @returns {HTMLElement}
 */
export function mascot(
  state = "idle",
  label = "Pip, the musecutor dragon",
  slot = "main",
) {
  const key = `${slot}:${state}:${label}`;
  const cached = cache.get(key);
  if (cached) return cached;
  const node = buildMascot(state, label);
  cache.set(key, node);
  return node;
}

/**
 * @param {MascotState} state
 * @param {string} label
 * @returns {HTMLElement}
 */
function buildMascot(state, label) {
  const eye =
    state === "sleepy"
      ? svg("path", {
          d: "M100 64 Q112 69 124 63",
          fill: "none",
          stroke: INK,
          "stroke-width": 3.6,
          "stroke-linecap": "round",
        })
      : [
          svg("ellipse", {
            cx: 112,
            cy: 62,
            rx: 11,
            ry: 7.5,
            fill: "#fff",
            stroke: INK,
            "stroke-width": 3.4,
          }),
          svg("path", {
            d: "M101 58 Q112 52 123 57",
            fill: "none",
            stroke: INK,
            "stroke-width": 3.6,
            "stroke-linecap": "round",
          }),
          svg("circle", { class: "eye", cx: 116, cy: 64, r: 2.8, fill: INK }),
        ];
  const mouth =
    state === "droopy"
      ? svg("path", {
          d: "M104 86 Q138 90 170 80",
          fill: "none",
          stroke: INK,
          "stroke-width": 3.4,
          "stroke-linecap": "round",
        })
      : [
          svg("path", {
            d: "M102 84 Q138 88 171 78",
            fill: "none",
            stroke: INK,
            "stroke-width": 3.4,
            "stroke-linecap": "round",
          }),
          svg("path", {
            d: "M122 86.5 L127 86.8 L124.5 93 Z M142 85.5 L147 84.8 L144.5 91.5 Z M160 82.5 L165 81.5 L162.5 88 Z",
            fill: "#fff",
            stroke: INK,
            "stroke-width": 2.2,
            "stroke-linejoin": "round",
          }),
        ];
  const shield =
    state === "sudo"
      ? svg(
          "g",
          { transform: "translate(146 128)" },
          svg("path", {
            d: "M22 0 L42 7 V24 C42 39 33 48 22 53 C11 48 2 39 2 24 V7 Z",
            fill: "#f2c14e",
            stroke: INK,
            "stroke-width": 3.4,
            "stroke-linejoin": "round",
          }),
          svg("path", {
            d: "M14 25 L20 31 L31 17",
            fill: "none",
            stroke: INK,
            "stroke-width": 4.4,
            "stroke-linecap": "round",
            "stroke-linejoin": "round",
          }),
        )
      : null;
  const zzz =
    state === "sleepy"
      ? [
          svg("text", { class: "zzz", x: 164, y: 44, "font-size": 15 }, "z"),
          svg("text", { class: "zzz", x: 176, y: 28, "font-size": 20 }, "z"),
        ]
      : null;

  const body = svg(
    "g",
    {
      class: "body-g",
      stroke: INK,
      "stroke-width": 4,
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
    },
    svg("path", { d: "M62 156 L16 184 L66 180 Z", fill: "#3363ad" }),
    svg("path", { d: "M58 96 L24 82 L34 104 L22 108 L52 120 Z", fill: "#2b4f8c" }),
    svg("path", { d: "M84 172 L84 182 M116 172 L116 182", fill: "none", "stroke-width": 5 }),
    svg("path", {
      d: "M66 182 Q66 176 76 176 L108 176 Q116 176 116 182 Q116 187 108 187 L76 187 Q66 187 66 182 Z",
      fill: "#3363ad",
    }),
    svg("path", {
      d: "M100 182 Q100 176 110 176 L142 176 Q150 176 150 182 Q150 187 142 187 L110 187 Q100 187 100 182 Z",
      fill: "#3363ad",
    }),
    svg("path", {
      d: "M84 40 C64 52 54 78 54 110 C54 146 68 174 90 176 L108 176 C128 172 138 146 136 112 C135 101 132 94 127 88 C144 90 162 88 170 80 C182 68 176 54 158 48 C132 39 100 32 84 40 Z",
      fill: "#4f83d1",
    }),
    svg("path", { d: "M84 44 L88 30 L96 42 L102 28 L108 42", fill: "none" }),
    svg("path", { d: "M80 56 L62 48 L72 66 Z", fill: "#2b4f8c" }),
    svg("path", {
      d: "M98 116 C102 130 103 140 100 150",
      fill: "none",
      stroke: INK,
      "stroke-width": 10,
    }),
    svg("path", {
      class: "arm-r",
      d: "M98 116 C102 130 103 140 100 150",
      fill: "none",
      stroke: "#4f83d1",
      "stroke-width": 5.5,
    }),
    svg("path", { d: "M100 150 l-5 6 M101 151 l0 7 M102 150 l5 6", fill: "none", "stroke-width": 3 }),
    svg("path", {
      d: "M158 62 a5 5 0 1 1 5 5 a3 3 0 1 0 -3 -3",
      fill: "none",
      "stroke-width": 2.8,
    }),
    eye,
    mouth,
  );

  return h(
    "span",
    { class: `mascot ${state}`, role: "img", "aria-label": label },
    svg(
      "svg",
      { viewBox: "0 0 200 200", "aria-hidden": "true" },
      svg("ellipse", { cx: 100, cy: 192, rx: 62, ry: 4.5, fill: "rgba(0,0,0,.22)" }),
      body,
      shield,
      zzz,
    ),
  );
}
