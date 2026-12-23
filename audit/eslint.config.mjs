export default [
    {
        files: ["**/*.js", "**/*.cjs", "**/*.mjs"],

        languageOptions: {
            ecmaVersion: "latest",
            sourceType: "commonjs"
        },

        rules: {
            "no-unreachable": "error",
            "no-dupe-keys": "error",
            "no-duplicate-case": "error",
            "no-constant-condition": "error",
            "no-unsafe-finally": "error",
            "no-unsafe-negation": "error",
            "no-sparse-arrays": "error",
            "no-eval": "error",
            "no-implied-eval": "error",
            "no-new-func": "error",
            "no-unused-vars": "warn",
            "no-empty": "warn",
            "eqeqeq": "warn",
            "no-var": "warn",
            "prefer-const": "warn"
        }
    }
];