// Syntax highlighting for the Code Visualizer: <code class="language-bash" x-data x-highlight>.
// highlight.js reads the element's text (already escaped by Blade) and writes back escaped markup.
import hljs from 'highlight.js/lib/common';
import 'highlight.js/styles/github-dark.css';

export default (el) => hljs.highlightElement(el);
