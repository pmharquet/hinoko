import { useEffect, useRef } from 'react'

/*
 * Star field behind the page header: a WebGL port of the "particles" shader
 * used in the Framer mock-up, with the mock-up's settings baked in.
 *
 * Each of the 30 layers is a lattice of points (peaks of sin(q)), scaled and
 * offset per layer so the lattices never line up; layers drift together and
 * each one twinkles at its own rate.
 */

const VERTEX = `#version 300 es
in vec2 a_pos;
void main() { gl_Position = vec4(a_pos, 0.0, 1.0); }`

const FRAGMENT = `#version 300 es
precision highp float;

uniform vec2 u_resolution;
uniform float u_time;
out vec4 fragColor;

const float SCALE = 0.9;
const float SPEED = 0.25;
const float LAYERS = 30.0;
const float BRIGHTNESS = 0.9;
const float GLOW = 0.55;
const float MIN_DISTANCE = 0.01;       // caps a star's peak intensity
const vec3 TINT = vec3(3.0, 1.5, 0.5); // per-channel phase of the layer colour
const vec2 DRIFT = vec2(0.0, 1.0);     // 90 degrees
const vec3 BACKGROUND = vec3(13.0, 11.0, 15.0) / 255.0;

void main() {
  vec2 uv = (2.0 * gl_FragCoord.xy - u_resolution) / u_resolution.y / SCALE;
  float t = u_time * SPEED;
  float sharpness = mix(0.3, 2.0, GLOW);
  vec3 light = vec3(0.0);

  for (float i = 21.0; i <= 20.0 + LAYERS; i += 1.0) {
    vec2 q = uv * 40.0 / i + cos(i * vec2(9.0, 7.0)) + DRIFT * t * 0.3;
    float twinkle = (sin(t * (1.0 + fract(i * 0.737) * 4.0) + i * 3.14) * 0.5 + 0.5) * 0.3 + 0.3;
    float d = pow(max(length(sin(q * 3.0)), MIN_DISTANCE), sharpness);
    light += (i * cos(i + TINT) + i) * BRIGHTNESS * 3e-4 * twinkle / d;
  }

  fragColor = vec4(BACKGROUND + tanh(light * light), 1.0);
}`

function compile(gl: WebGL2RenderingContext, type: number, source: string) {
  const shader = gl.createShader(type)!
  gl.shaderSource(shader, source)
  gl.compileShader(shader)
  if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
    throw new Error(gl.getShaderInfoLog(shader) ?? 'shader compilation failed')
  }
  return shader
}

export function Particles({ className }: { className?: string }) {
  const ref = useRef<HTMLCanvasElement>(null)

  useEffect(() => {
    const canvas = ref.current
    const gl = canvas?.getContext('webgl2', { antialias: false, alpha: false })
    if (!canvas || !gl) return

    let program: WebGLProgram
    try {
      program = gl.createProgram()
      gl.attachShader(program, compile(gl, gl.VERTEX_SHADER, VERTEX))
      gl.attachShader(program, compile(gl, gl.FRAGMENT_SHADER, FRAGMENT))
      gl.linkProgram(program)
      if (!gl.getProgramParameter(program, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(program) ?? 'link failed')
    } catch (err) {
      console.warn('Particles disabled:', err)
      return
    }
    gl.useProgram(program)

    // One triangle covering the viewport.
    const buffer = gl.createBuffer()
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer)
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW)
    const pos = gl.getAttribLocation(program, 'a_pos')
    gl.enableVertexAttribArray(pos)
    gl.vertexAttribPointer(pos, 2, gl.FLOAT, false, 0, 0)
    const uResolution = gl.getUniformLocation(program, 'u_resolution')
    const uTime = gl.getUniformLocation(program, 'u_time')

    // Without a GPU (virtual machine, remote desktop) the processor draws, and an animation keeps it from the rest of the page.
    const info = gl.getExtension('WEBGL_debug_renderer_info')
    const renderer = String(gl.getParameter(info ? info.UNMASKED_RENDERER_WEBGL : gl.RENDERER))
    const software = /swiftshader|llvmpipe|softpipe|basic render/i.test(renderer)
    const still = software || window.matchMedia('(prefers-reduced-motion: reduce)').matches
    const start = performance.now()
    let frame = 0

    const draw = (now: number) => {
      gl.uniform1f(uTime, (now - start) / 1000)
      gl.drawArrays(gl.TRIANGLES, 0, 3)
      if (!still) frame = requestAnimationFrame(draw)
    }

    // Rendered at CSS-pixel resolution, like the mock-up, whatever the DPR.
    const resize = () => {
      canvas.width = Math.max(1, canvas.clientWidth)
      canvas.height = Math.max(1, canvas.clientHeight)
      gl.viewport(0, 0, canvas.width, canvas.height)
      gl.uniform2f(uResolution, canvas.width, canvas.height)
      if (still) draw(start)
    }
    const observer = new ResizeObserver(resize)
    // Calls `resize` at once, which is enough for a still image.
    observer.observe(canvas)
    if (!still) {
      resize()
      frame = requestAnimationFrame(draw)
    }

    return () => {
      cancelAnimationFrame(frame)
      observer.disconnect()
      // Free GPU objects but keep the context: React may mount again on the
      // same canvas (StrictMode), and a lost context cannot compile shaders.
      gl.deleteBuffer(buffer)
      gl.deleteProgram(program)
    }
  }, [])

  return <canvas ref={ref} className={className} aria-hidden="true" />
}
