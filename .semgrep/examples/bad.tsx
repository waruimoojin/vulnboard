// Exemples testés par `semgrep --test .semgrep/`.
export function Bad({ html, token }: { html: string; token: string }) {
  // ruleid: vulnboard-token-in-web-storage
  localStorage.setItem("token", token);
  // ruleid: vulnboard-react-dangerously-set-inner-html
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}

export function Good({ text }: { text: string }) {
  // ok: vulnboard-react-dangerously-set-inner-html
  return <div>{text}</div>;
}
