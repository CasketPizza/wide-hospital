/* Theme Hospital presentation filter:
 * exact integer enlargement = nearest; every other scale = sharp bilinear.
 * Sharp bilinear retains a flat pixel centre and only blends near boundaries,
 * avoiding the full-frame softness of ordinary bilinear scaling.
 */
#if defined(VERTEX)

#if __VERSION__ >= 130
#define COMPAT_VARYING out
#define COMPAT_ATTRIBUTE in
#else
#define COMPAT_VARYING varying
#define COMPAT_ATTRIBUTE attribute
#endif

COMPAT_ATTRIBUTE vec4 VertexCoord;
COMPAT_ATTRIBUTE vec4 COLOR;
COMPAT_ATTRIBUTE vec4 TexCoord;
COMPAT_VARYING vec4 TEX0;
uniform mat4 MVPMatrix;

void main()
{
    gl_Position = MVPMatrix * VertexCoord;
    TEX0 = TexCoord;
}

#elif defined(FRAGMENT)

#if __VERSION__ >= 130
#define COMPAT_VARYING in
#define COMPAT_TEXTURE texture
out vec4 FragColor;
#else
#define COMPAT_VARYING varying
#define COMPAT_TEXTURE texture2D
#define FragColor gl_FragColor
#endif

#ifdef GL_ES
precision highp float;
#endif

uniform sampler2D Texture;
uniform vec2 OutputSize;
uniform vec2 TextureSize;
uniform vec2 InputSize;
COMPAT_VARYING vec4 TEX0;

vec4 nearest_sample(vec2 uv)
{
    vec2 texel = floor(uv * TextureSize) + vec2(0.5);
    return COMPAT_TEXTURE(Texture, texel / TextureSize);
}

vec4 bilinear_sample(vec2 uv)
{
    vec2 p = uv * TextureSize - vec2(0.5);
    vec2 base = floor(p);
    vec2 f = fract(p);
    vec2 inv = vec2(1.0) / TextureSize;
    vec4 a = COMPAT_TEXTURE(Texture, (base + vec2(0.5, 0.5)) * inv);
    vec4 b = COMPAT_TEXTURE(Texture, (base + vec2(1.5, 0.5)) * inv);
    vec4 c = COMPAT_TEXTURE(Texture, (base + vec2(0.5, 1.5)) * inv);
    vec4 d = COMPAT_TEXTURE(Texture, (base + vec2(1.5, 1.5)) * inv);
    return mix(mix(a, b, f.x), mix(c, d, f.x), f.y);
}

vec4 sharp_bilinear_sample(vec2 uv, vec2 scale)
{
    vec2 p = uv * TextureSize;
    vec2 centre = floor(p) + vec2(0.5);
    vec2 region = max(vec2(0.0001), vec2(0.5) - vec2(0.5) / max(scale, vec2(1.0001)));
    vec2 sharpened = centre + clamp((p - centre) / region, vec2(-1.0), vec2(1.0)) * vec2(0.5);
    return bilinear_sample(sharpened / TextureSize);
}

void main()
{
    vec2 scale = OutputSize / InputSize;
    vec2 whole = floor(scale + vec2(0.5));
    bool integer_scale = scale.x >= 1.0 && scale.y >= 1.0 &&
        abs(scale.x - whole.x) < 0.001 && abs(scale.y - whole.y) < 0.001;
    FragColor = integer_scale ? nearest_sample(TEX0.xy) : sharp_bilinear_sample(TEX0.xy, scale);
}

#endif
