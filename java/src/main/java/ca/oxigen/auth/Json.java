package ca.oxigen.auth;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Minimal JSON codec (RFC 8259) so the SDK has no third-party dependencies. */
public final class Json {
  private final String text;
  private int index;

  private Json(String text) {
    this.text = text;
  }

  public static Object parse(String text) {
    Json parser = new Json(text);
    parser.space();
    Object value = parser.value();
    parser.space();
    if (parser.index != text.length()) throw new IllegalArgumentException("Trailing data");
    return value;
  }

  @SuppressWarnings("unchecked")
  public static Map<String, Object> object(String text) {
    Object value = parse(text);
    if (!(value instanceof Map)) throw new IllegalArgumentException("Not an object");
    return (Map<String, Object>) value;
  }

  private void space() {
    while (index < text.length() && Character.isWhitespace(text.charAt(index))) index++;
  }

  private Object value() {
    if (index >= text.length()) throw new IllegalArgumentException("Unexpected end");
    char c = text.charAt(index);
    switch (c) {
      case '{': return objectValue();
      case '[': return arrayValue();
      case '"': return string();
      case 't': expect("true"); return Boolean.TRUE;
      case 'f': expect("false"); return Boolean.FALSE;
      case 'n': expect("null"); return null;
      default: return number();
    }
  }

  private void expect(String word) {
    if (!text.startsWith(word, index)) throw new IllegalArgumentException("Invalid literal");
    index += word.length();
  }

  private Map<String, Object> objectValue() {
    Map<String, Object> result = new LinkedHashMap<>();
    index++;
    space();
    if (text.charAt(index) == '}') { index++; return result; }
    while (true) {
      space();
      String key = string();
      space();
      if (text.charAt(index++) != ':') throw new IllegalArgumentException("Expected :");
      space();
      result.put(key, value());
      space();
      char c = text.charAt(index++);
      if (c == '}') return result;
      if (c != ',') throw new IllegalArgumentException("Expected ,");
    }
  }

  private List<Object> arrayValue() {
    List<Object> result = new ArrayList<>();
    index++;
    space();
    if (text.charAt(index) == ']') { index++; return result; }
    while (true) {
      space();
      result.add(value());
      space();
      char c = text.charAt(index++);
      if (c == ']') return result;
      if (c != ',') throw new IllegalArgumentException("Expected ,");
    }
  }

  private String string() {
    if (text.charAt(index++) != '"') throw new IllegalArgumentException("Expected string");
    StringBuilder out = new StringBuilder();
    while (true) {
      char c = text.charAt(index++);
      if (c == '"') return out.toString();
      if (c != '\\') { out.append(c); continue; }
      char e = text.charAt(index++);
      switch (e) {
        case 'b': out.append('\b'); break;
        case 'f': out.append('\f'); break;
        case 'n': out.append('\n'); break;
        case 'r': out.append('\r'); break;
        case 't': out.append('\t'); break;
        case 'u': out.append((char) Integer.parseInt(text.substring(index, index + 4), 16)); index += 4; break;
        default: out.append(e);
      }
    }
  }

  private Object number() {
    int start = index;
    while (index < text.length() && "+-0123456789.eE".indexOf(text.charAt(index)) >= 0) index++;
    String raw = text.substring(start, index);
    if (raw.isEmpty()) throw new IllegalArgumentException("Invalid value");
    if (raw.contains(".") || raw.contains("e") || raw.contains("E")) return Double.parseDouble(raw);
    return Long.parseLong(raw);
  }

  public static String stringify(Object value) {
    StringBuilder out = new StringBuilder();
    write(out, value);
    return out.toString();
  }

  private static void write(StringBuilder out, Object value) {
    if (value == null) out.append("null");
    else if (value instanceof String s) {
      out.append('"');
      for (char c : s.toCharArray()) {
        if (c == '"' || c == '\\') out.append('\\').append(c);
        else if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
        else out.append(c);
      }
      out.append('"');
    } else if (value instanceof Map<?, ?> map) {
      out.append('{');
      boolean first = true;
      for (Map.Entry<?, ?> entry : map.entrySet()) {
        if (!first) out.append(',');
        first = false;
        write(out, String.valueOf(entry.getKey()));
        out.append(':');
        write(out, entry.getValue());
      }
      out.append('}');
    } else if (value instanceof Iterable<?> list) {
      out.append('[');
      boolean first = true;
      for (Object item : list) {
        if (!first) out.append(',');
        first = false;
        write(out, item);
      }
      out.append(']');
    } else out.append(value);
  }
}
