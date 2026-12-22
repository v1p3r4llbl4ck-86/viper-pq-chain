/** @type {import('ts-jest').JestConfigWithTsJest} */
module.exports = {
  testEnvironment: "node",
  testMatch: ["**/__tests__/**/*.test.ts"],
  // The @noble libraries are ES modules only: Jest's module system needs them
  // in CommonJS, so ts-jest compiles them as well (Node.js itself loads them
  // with `require` from 20.19 on, see `engines`).
  transform: {
    "^.+\\.ts$": ["ts-jest", { tsconfig: "tsconfig.json" }],
    "^.+\\.js$": [
      "ts-jest",
      { tsconfig: { allowJs: true, module: "CommonJS", target: "ES2022", esModuleInterop: true } },
    ],
  },
  transformIgnorePatterns: ["/node_modules/(?!@noble/)"],
  moduleNameMapper: {
    "^(\\.{1,2}/.*)\\.js$": "$1",
  },
  testTimeout: 60000,
};
