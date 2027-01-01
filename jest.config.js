/** @type {import('jest').Config} */
module.exports = {
    testEnvironment: 'node',
    clearMocks: true,
    testMatch: [ '<rootDir>/test/**/*.test.js' ],
    // run the server sources through babel-jest, so tests do not depend on a build
    transform: {
        '\\.js$': 'babel-jest'
    },
    // jose is published as an ES module only
    transformIgnorePatterns: [ '/node_modules/(?!jose/)' ],
    testTimeout: 30000,
    setupFiles: ["<rootDir>/jest.setup.js"],
};
