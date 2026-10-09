/// <reference types="vite/client" />

// Allow CSS side-effect imports in TypeScript
declare module '*.css' {
  const content: string;
  export default content;
}
