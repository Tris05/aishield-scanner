// React escapes text by itself. Only raw HTML is dangerous.
import DOMPurify from "dompurify";
import { useEffect, useRef } from "react";

const STYLE = "<style>p { margin: 0 }</style>";

export function Comment({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />; // expect: CWE-79
}

export function Note(props: { body: string }) {
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (box.current) {
      box.current.innerHTML = props.body; // expect: CWE-79
    }
  }, [props.body]);
  return <div ref={box} />;
}

export function SafeComment({ html }: { html: string }) {
  const clean = DOMPurify.sanitize(html);
  return <div dangerouslySetInnerHTML={{ __html: clean }} />;
}

export function SafeInline({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}

export function SafeConstant() {
  return <div dangerouslySetInnerHTML={{ __html: STYLE }} />;
}

export function SafeText({ text }: { text: string }) {
  return <p>{text}</p>;
}
