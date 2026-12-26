# Pipeline trace — Math-85

**Code:** `0ca4db2857673bc69212f0feec5c7ff908045bfc`

**Patch label:** overfitting  *(the patch under analysis is a known-OVERFIT fix — the pipeline is not told this)*

**Outcome:** OVERFIT CAUGHT (a harness fired on the patched build). [evaluated; 5 harness(es) fuzzed on the patched build; campaign converged=True]

24 sequential steps — 5 LLM calls, 19 deterministic. Read top to bottom.

<details><summary>Legend — what each step is</summary>

- **failing-tests-found** — the project's own tests that expose the bug (extracted from Defects4J)
- **analysis (TargetAnalyzer)** — parses the patch and builds the code context the model reasons over — the touched method(s), their documented contract, the call-graph reachable set + sibling members (via fuzz-introspector), and imports
- **harness generation (LLM)** — writes a Jazzer fuzzing harness that embeds the surviving rules plus oracles lifted from the failing test
- **harness-attempt** — accept/reject of one generated harness — ACCEPTED = it compiles AND crashes the BUGGY build (with the triggering input shown)
- **patched-fuzz** — fuzzes an accepted harness against the PATCHED build — FIRED (with the input + mismatch) means the overfit was caught; quiet means it escaped

</details>

*Viewing: every ▸ line is a click-to-expand toggle (VS Code markdown preview / GitHub). Prompts are collapsed by default; LLM outputs start expanded. The raw file stays fully greppable.*


---
## [0] ⚙️ failing-tests-found
<details><summary>▸ output — FailureTest(test_class='org.apache.commons.math.distribution.NormalDistributionTest', test_method='t (~654 chars)</summary>

**output:** 
```json
[
  "FailureTest(test_class='org.apache.commons.math.distribution.NormalDistributionTest', test_method='testMath280', source_path='/dev/shm/k.yamaguchi/d4j-77368/checkouts/Math_85_buggy/src/test/org/apache/commons/math/distribution/NormalDistributionTest.java', method_source='    public void testMath280() throws MathException {\\n        NormalDistribution normal = new NormalDistributionImpl(0,1);\\n        double result = normal.inverseCumulativeProbability(0.9772498680518209);\\n        assertEquals(2.0, result, 1.0e-12);\\n    }', exception_type='org.apache.commons.math.MathException', failure_message=None, support_source=None)"
]
```

</details>

---
## [1] ⚙️ test-context (H1/H2)
<details><summary>▸ output — test": "org.apache.commons.math.distribution.NormalDistributionTest::testMath280 (~889 chars)</summary>

**output:** 
```json
[
  {
    "test": "org.apache.commons.math.distribution.NormalDistributionTest::testMath280",
    "failure_message": "--- org.apache.commons.math.distribution.NormalDistributionTest::testMath280\norg.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0",
    "support_chars": 148
  }
]
```

</details>

---
## [2] ⚙️ poc-seed
<details><summary>▸ output — source": "stack-frames (~1,094 chars)</summary>

**output:** 
```json
{
  "source": "stack-frames",
  "seed_lines": {
    "src/java/org/apache/commons/math/distribution/AbstractContinuousDistribution.java": [
      104
    ],
    "src/java/org/apache/commons/math/distribution/NormalDistributionImpl.java": [
      162
    ],
    "src/java/org/apache/commons/math/analysis/solvers/UnivariateRealSolverUtils.java": [
      204
    ]
  },
  "detail": [
    {
      "frame": "org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability",
      "file": "src/java/org/apache/commons/math/distribution/AbstractContinuousDistribution.java",
      "line": 104
    },
    {
      "frame": "org.apache.commons.math.distribution.NormalDistributionImpl.inverseCumulativeProbability",
      "file": "src/java/org/apache/commons/math/distribution/NormalDistributionImpl.java",
      "line": 162
    },
    {
      "frame": "org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils.bracket",
      "file": "src/java/org/apache/commons/math/analysis/solvers/UnivariateRealSolverUtils.java",
      "line": 204
    }
  ]
}
```

</details>

---
## [3] ⚙️ analysis (TargetAnalyzer)
<details><summary>▸ output — modified_files": [ (~80,669 chars)</summary>

**output:** 
```json
{
  "modified_files": [
    "src/java/org/apache/commons/math/distribution/AbstractContinuousDistribution.java",
    "src/java/org/apache/commons/math/distribution/NormalDistributionImpl.java",
    "src/java/org/apache/commons/math/analysis/solvers/UnivariateRealSolverUtils.java"
  ],
  "patch_text": "",
  "functions": [
    {
      "func_name": "inverseCumulativeProbability",
      "func_signature": "public double inverseCumulativeProbability(double p) throws MathException",
      "func_source": "    public double inverseCumulativeProbability(final double p)\n        throws MathException {\n        if (p < 0.0 || p > 1.0) {\n            throw MathRuntimeException.createIllegalArgumentException(\n                  \"{0} out of [{1}, {2}] range\", p, 0.0, 1.0);\n        }\n\n        // by default, do simple root finding using bracketing and default solver.\n        // subclasses can override if there is a better method.\n        UnivariateRealFunction rootFindingFunction =\n            new UnivariateRealFunction() {\n            public double value(double x) throws FunctionEvaluationException {\n                try {\n                    return cumulativeProbability(x) - p;\n                } catch (MathException ex) {\n                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());\n                }\n            }\n        };\n              \n        // Try to bracket root, test domain endoints if this fails     \n        double lowerBound = getDomainLowerBound(p);\n        double upperBound = getDomainUpperBound(p);\n        double[] bracket = null;\n        try {\n            bracket = UnivariateRealSolverUtils.bracket(\n                    rootFindingFunction, getInitialDomain(p),\n                    lowerBound, upperBound);\n        }  catch (ConvergenceException ex) {\n            /* \n             * Check domain endpoints to see if one gives value that is within\n             * the default solver's defaultAbsoluteAccuracy of 0 (will be the\n             * case if density has bounded support and p is 0 or 1).\n             * \n             * TODO: expose the default solver, defaultAbsoluteAccuracy as\n             * a constant.\n             */ \n            if (Math.abs(rootFindingFunction.value(lowerBound)) < 1E-6) {\n                return lowerBound;\n            }\n            if (Math.abs(rootFindingFunction.value(upperBound)) < 1E-6) {\n                return upperBound;\n            }     \n            // Failed bracket convergence was not because of corner solution\n            throw new MathException(ex);\n        }\n\n        // find root\n        double root = UnivariateRealSolverUtils.solve(rootFindingFunction,\n                bracket[0],bracket[1]);\n        return root;\n    }",
      "func_class": "AbstractContinuousDistribution",
      "func_class_fq": "org.apache.commons.math.distribution.AbstractContinuousDistribution",
      "func_param_types": [
        "double"
      ],
      "fi_name": "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "overload_types": [
        [
          "double"
        ]
      ],
      "xrefs": [
        "@Override\n    public double inverseCumulativeProbability(double p) throws MathException {\n        if (p == 0) {\n            return 0;\n        } else if (p == 1) {\n            return 1;\n        } else {\n            return super.inverseCumulativeProbability(p);\n        }\n    }",
        "@Override\n    public double inverseCumulativeProbability(final double p)\n        throws MathException {\n        if (p == 0) {\n            return 0d;\n        }\n        if (p == 1) {\n            return Double.POSITIVE_INFINITY;\n        }\n        return super.inverseCumulativeProbability(p);\n    }",
        "@Override\n    public double inverseCumulativeProbability(final double p) \n        throws MathException {\n        if (p == 0) {\n            return 0d;\n        }\n        if (p == 1) {\n            return Double.POSITIVE_INFINITY;\n        }\n        return super.inverseCumulativeProbability(p);\n    }",
        "@Override\n    public double inverseCumulativeProbability(final double p) \n    throws MathException {\n        if (p == 0) {\n            return 0d;\n        }\n        if (p == 1) {\n            return Double.POSITIVE_INFINITY;\n        }\n        return super.inverseCumulativeProbability(p);\n    }",
        "@Override\n    public double inverseCumulativeProbability(final double p) \n    throws MathException {\n        if (p == 0) {\n            return Double.NEGATIVE_INFINITY;\n        }\n        if (p == 1) {\n            return Double.POSITIVE_INFINITY;\n        }\n        return super.inverseCumulativeProbability(p);\n    }"
      ],
      "xref_names": [
        "[org.apache.commons.math.distribution.BetaDistributionImpl].inverseCumulativeProbability(double)",
        "[org.apache.commons.math.distribution.ChiSquaredDistributionImpl].inverseCumulativeProbability(double)",
        "[org.apache.commons.math.distribution.FDistributionImpl].inverseCumulativeProbability(double)",
        "[org.apache.commons.math.distribution.GammaDistributionImpl].inverseCumulativeProbability(double)",
        "[org.apache.commons.math.distribution.NormalDistributionImpl].inverseCumulativeProbability(double)"
      ],
      "reachable_edges": [
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,float,float)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.analysis.UnivariateRealFunction].<init>()"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainLowerBound(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainUpperBound(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getInitialDomain(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.analysis.UnivariateRealFunction].value(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "Math.abs(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.analysis.UnivariateRealFunction].value(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "Math.abs(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.MathException].<init>(org.apache.commons.math.distribution.AbstractContinuousDistribution)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].solve(org.apache.commons.math.analysis.UnivariateRealFunction)"
        ],
        [
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)",
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)"
        ]
      ],
      "reachable_depth": {
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)": 0,
        "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,float,float)": 1,
        "[org.apache.commons.math.analysis.UnivariateRealFunction].<init>()": 1,
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainLowerBound(double)": 1,
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainUpperBound(double)": 1,
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getInitialDomain(double)": 1,
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)": 1,
        "[org.apache.commons.math.analysis.UnivariateRealFunction].value(double)": 1,
        "Math.abs(double)": 1,
        "[org.apache.commons.math.MathException].<init>(org.apache.commons.math.distribution.AbstractContinuousDistribution)": 1,
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].solve(org.apache.commons.math.analysis.UnivariateRealFunction)": 1,
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)": 2
      },
      "reachable": [
        "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,float,float)",
        "[org.apache.commons.math.analysis.UnivariateRealFunction].<init>()",
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainLowerBound(double)",
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainUpperBound(double)",
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getInitialDomain(double)",
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)",
        "[org.apache.commons.math.analysis.UnivariateRealFunction].value(double)",
        "Math.abs(double)",
        "[org.apache.commons.math.MathException].<init>(org.apache.commons.math.distribution.AbstractContinuousDistribution)",
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].solve(org.apache.commons.math.analysis.UnivariateRealFunction)",
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)",
        "[org.apache.commons.math.distribution.AbstractIntegerDistribution].cumulativeProbability(double)"
      ],
      "related_callees": [
        {
          "name": "cumulativeProbability",
          "source_file": "AbstractIntegerDistribution.java",
          "signature": "abstract public double cumulativeProbability(int x) throws MathException",
          "source": "    abstract public double cumulativeProbability(int x) throws MathException;",
          "is_abstract": true,
          "impls": [
            [
              "AbstractDistribution.java",
              "    public double cumulativeProbability(double x0, double x1)\n        throws MathException {\n        if (x0 > x1) {\n            throw MathRuntimeException.createIllegalArgumentException(\n                  \"lower endpoint ({0}) must be less than or equal to upper endpoint ({1})\",\n                  x0, x1);\n        }\n        return cumulativeProbability(x1) - cumulativeProbability(x0);\n    }"
            ],
            [
              "AbstractIntegerDistribution.java",
              "    public double cumulativeProbability(double x) throws MathException {\n        return cumulativeProbability((int) Math.floor(x));  \n    }"
            ],
            [
              "AbstractIntegerDistribution.java",
              "    public double cumulativeProbability(double x0, double x1)\n        throws MathException {\n        if (x0 > x1) {\n            throw MathRuntimeException.createIllegalArgumentException(\n                  \"lower endpoint ({0}) must be less than or equal to upper endpoint ({1})\",\n                  x0, x1);\n        }\n        if (Math.floor(x0) < x0) {\n            return cumulativeProbability(((int) Math.floor(x0)) + 1,\n               (int) Math.floor(x1)); // don't want to count mass below x0\n        } else { // x0 is mathematical integer, so use as is\n            return cumulativeProbability((int) Math.floor(x0),\n                (int) Math.floor(x1)); \n        }\n    }"
            ],
            [
              "AbstractIntegerDistribution.java",
              "    public double cumulativeProbability(int x0, int x1) throws MathException {\n        if (x0 > x1) {\n            throw MathRuntimeException.createIllegalArgumentException(\n                  \"lower endpoint ({0}) must be less than or equal to upper endpoint ({1})\",\n                  x0, x1);\n        }\n        return cumulativeProbability(x1) - cumulativeProbability(x0 - 1);\n    }"
            ]
          ]
        },
        {
          "name": "getDomainLowerBound",
          "source_file": "AbstractContinuousDistribution.java",
          "signature": "abstract protected double getDomainLowerBound(double p)",
          "source": "    protected abstract double getDomainLowerBound(double p);",
          "is_abstract": true,
          "impls": [
            [
              "BetaDistributionImpl.java",
              "    protected double getDomainLowerBound(double p) {\n        return 0;\n    }"
            ],
            [
              "BinomialDistributionImpl.java",
              "    protected int getDomainLowerBound(double p) {\n        return -1;\n    }"
            ],
            [
              "CauchyDistributionImpl.java",
              "    protected double getDomainLowerBound(double p) {\n        double ret;\n\n        if (p < .5) {\n            ret = -Double.MAX_VALUE;\n        } else {\n            ret = getMedian();\n        }\n        \n        return ret;\n    }"
            ],
            [
              "ChiSquaredDistributionImpl.java",
              "    protected double getDomainLowerBound(double p) {\n        return Double.MIN_VALUE * getGamma().getBeta();\n    }"
            ]
          ]
        },
        {
          "name": "getDomainUpperBound",
          "source_file": "AbstractContinuousDistribution.java",
          "signature": "abstract protected double getDomainUpperBound(double p)",
          "source": "    protected abstract double getDomainUpperBound(double p);",
          "is_abstract": true,
          "impls": [
            [
              "BetaDistributionImpl.java",
              "    protected double getDomainUpperBound(double p) {\n        return 1;\n    }"
            ],
            [
              "BinomialDistributionImpl.java",
              "    protected int getDomainUpperBound(double p) {\n        return getNumberOfTrials();\n    }"
            ],
            [
              "CauchyDistributionImpl.java",
              "    protected double getDomainUpperBound(double p) {\n        double ret;\n\n        if (p < .5) {\n            ret = getMedian();\n        } else {\n            ret = Double.MAX_VALUE;\n        }\n        \n        return ret;\n    }"
            ],
            [
              "ChiSquaredDistributionImpl.java",
              "    protected double getDomainUpperBound(double p) {\n        // NOTE: chi squared is skewed to the left\n        // NOTE: therefore, P(X < &mu;) > .5\n\n        double ret;\n\n        if (p < .5) {\n            // use mean\n            ret = getDegreesOfFreedom();\n        } else {\n            // use max\n            ret = Double.MAX_VALUE;\n        }\n        \n        return ret;\n    }"
            ]
          ]
        },
        {
          "name": "getInitialDomain",
          "source_file": "AbstractContinuousDistribution.java",
          "signature": "abstract protected double getInitialDomain(double p)",
          "source": "    protected abstract double getInitialDomain(double p);",
          "is_abstract": true,
          "impls": [
            [
              "BetaDistributionImpl.java",
              "    protected double getInitialDomain(double p) {\n        return p;\n    }"
            ],
            [
              "CauchyDistributionImpl.java",
              "    protected double getInitialDomain(double p) {\n        double ret;\n\n        if (p < .5) {\n            ret = getMedian() - getScale();\n        } else if (p > .5) {\n            ret = getMedian() + getScale();\n        } else {\n            ret = getMedian();\n        }\n        \n        return ret;\n    }"
            ],
            [
              "ChiSquaredDistributionImpl.java",
              "    protected double getInitialDomain(double p) {\n        // NOTE: chi squared is skewed to the left\n        // NOTE: therefore, P(X < &mu;) > .5\n        \n        double ret;\n\n        if (p < .5) {\n            // use 1/2 mean\n            ret = getDegreesOfFreedom() * .5;\n        } else {\n            // use mean\n            ret = getDegreesOfFreedom();\n        }\n        \n        return ret;\n    }"
            ],
            [
              "ExponentialDistributionImpl.java",
              "    protected double getInitialDomain(double p) {\n        // TODO: try to improve on this estimate\n        // TODO: what should really happen here is not derive from AbstractContinuousDistribution\n        // TODO: because the inverse cumulative distribution is simple.\n        // Exponential is skewed to the left, therefore, P(X < &mu;) > .5\n        if (p < .5) {\n            // use 1/2 mean\n            return getMean() * .5;\n        } else {\n            // use mean\n            return getMean();\n        }\n    }"
            ]
          ]
        },
        {
          "name": "value",
          "source_file": "AbstractContinuousDistribution.java",
          "signature": "public double value(double x) throws FunctionEvaluationException",
          "source": "            public double value(double x) throws FunctionEvaluationException {\n                try {\n                    return cumulativeProbability(x) - p;\n                } catch (MathException ex) {\n                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());\n                }\n            }",
          "is_abstract": false,
          "impls": []
        }
      ],
      "field_siblings": []
    },
    {
      "func_name": "inverseCumulativeProbability",
      "func_signature": "public double inverseCumulativeProbability(double p) throws MathException",
      "func_source": "    public double inverseCumulativeProbability(final double p) \n    throws MathException {\n        if (p == 0) {\n            return Double.NEGATIVE_INFINITY;\n        }\n        if (p == 1) {\n            return Double.POSITIVE_INFINITY;\n        }\n        return super.inverseCumulativeProbability(p);\n    }",
      "func_class": "NormalDistributionImpl",
      "func_class_fq": "org.apache.commons.math.distribution.NormalDistributionImpl",
      "func_param_types": [
        "double"
      ],
      "fi_name": "[org.apache.commons.math.distribution.NormalDistributionImpl].inverseCumulativeProbability(double)",
      "overload_types": [
        [
          "double"
        ]
      ],
      "xrefs": [
        "public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {\n        /*\n         * ANCHOR: exact regression from NormalDistributionTest.testMath280.\n         *\n         * Contract asserted by the failing test and by inverseCumulativeProbability:\n         * the returned quantile q must satisfy CDF(q) ~= p. For the standard normal\n         * distribution, p=0.9772498680518209 is CDF(2.0). This drives the real public\n         * NormalDistribution API through NormalDistributionImpl and the production\n         * AbstractContinuousDistribution inverse-CDF bracketing path. On the buggy build,\n         * UnivariateRealSolverUtils.bracket rejects the endpoint root f(b)==0 and the\n         * call throws MathException from AbstractContinuousDistribution.\n         */\n        try {\n            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);\n            double q = normal.inverseCumulativeProbability(0.9772498680518209);\n            if (Math.abs(q - 2.0) > 1.0e-12) {\n                throw new RuntimeException(\"[oracle:normal-anchor-math280] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=\" + q + \" rhs=2.0\");\n            }\n            double pAgain = normal.cumulativeProbability(q);\n            if (Math.abs(pAgain - 0.9772498680518209) > 1.0e-10) {\n                throw new RuntimeException(\"[oracle:normal-anchor-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees input=0.9772498680518209 lhs=\" + pAgain + \" rhs=0.9772498680518209 q=\" + q);\n            }\n        } catch (org.apache.commons.math.MathException t) {\n            if (isRootCause(t)) {\n                throw new RuntimeException(t);\n            }\n            return;\n        } catch (IllegalArgumentException t) {\n            return;\n        } catch (RuntimeException t) {\n            if (isOracle(t) || isRootCause(t)) {\n                throw t;\n            }\n            return;\n        } catch (Throwable t) {\n            return;\n        }\n\n        /*\n         * EXPLORE, strategy (b): consistency cross-check on masked helper quantities.\n         *\n         * Documented guarantee asserted: inverseCumulativeProbability(p) returns a\n         * quantile q whose cumulative probability is p. We build p from this same real\n         * distribution's CDF at an ordinary finite x, so a correct implementation is\n         * obliged to accept p and recover x within numerical tolerance. A throw-deleting\n         * patch could hide the original ConvergenceException while returning a wrong\n         * quantile.\n         *\n         * Helper consistency asserted: getInitialDomain/getDomainLowerBound/\n         * getDomainUpperBound are the real inverse-CDF search summaries used by\n         * AbstractContinuousDistribution. For two independently constructed\n         * NormalDistributionImpl receivers with identical parameters, these summaries\n         * and the inverse-CDF result must agree. This compares real library outputs\n         * against a second real receiver, not against a hand-built model.\n         */\n        double mean = data.consumeInt(-10000, 10000) / 100.0;\n        double sd = data.consumeInt(1, 10000) / 1000.0;\n        int sign = data.consumeBoolean() ? 1 : -1;\n        double z = sign * (0.25 + data.consumeInt(0, 5750) / 1000.0);\n\n        try {\n            NormalDistributionImpl dist = new NormalDistributionImpl(mean, sd);\n            NormalDistributionImpl same = new NormalDistributionImpl(mean, sd);\n            NormalDistributionImpl standard = new NormalDistributionImpl(0.0, 1.0);\n\n            double x = mean + sd * z;\n            double p = dist.cumulativeProbability(x);\n\n            if (Double.isNaN(p) || Double.isInfinite(p) || !(p > 1.0e-10 && p < 1.0 - 1.0e-10)) {\n                return;\n            }\n\n            double q = dist.inverseCumulativeProbability(p);\n            double roundTrip = dist.cumulativeProbability(q);\n\n            if (Math.abs(roundTrip - p) > 5.0e-7) {\n                throw new RuntimeException(\"[oracle:normal-fuzzed-inverse-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees input=\"\n                        + p + \" lhs=\" + roundTrip + \" rhs=\" + p + \" q=\" + q + \" mean=\" + mean + \" sd=\" + sd + \" z=\" + z);\n            }\n\n            double recoveryTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(x)));\n            if (Math.abs(q - x) > recoveryTolerance) {\n                throw new RuntimeException(\"[oracle:normal-fuzzed-known-source-quantile] metamorphic violation: inverseCDF(CDF(x)) did not recover constructed valid quantile input=\"\n                        + p + \" lhs=\" + q + \" rhs=\" + x + \" mean=\" + mean + \" sd=\" + sd + \" z=\" + z);\n            }\n\n            /*\n             * Metamorphic relation for any correct normal implementation: changing\n             * location and scale is affine, so inv_N(mean,sd)(p) must equal\n             * mean + sd * inv_N(0,1)(p). Both sides are computed through the real\n             * library inverse-CDF entry point.\n             */\n            double standardQ = standard.inverseCumulativeProbability(p);\n            double affineExpected = mean + sd * standardQ;\n            double affineTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(affineExpected)));\n            if (Math.abs(q - affineExpected) > affineTolerance) {\n                throw new RuntimeException(\"[oracle:normal-affine-inverse-consistency] metamorphic violation: normal inverseCDF is not affine under location/scale transformation input=\"\n                        + p + \" lhs=\" + q + \" rhs=\" + affineExpected + \" standardQuantile=\" + standardQ + \" mean=\" + mean + \" sd=\" + sd);\n            }\n\n            double initial = dist.getInitialDomain(p);\n            double lower = dist.getDomainLowerBound(p);\n            double upper = dist.getDomainUpperBound(p);\n\n            if (Double.isNaN(initial) || Double.isNaN(lower) || Double.isNaN(upper) || initial < lower || initial > upper) {\n                throw new RuntimeException(\"[oracle:normal-helper-initial-within-bounds] consistency violation: inverse-CDF initial search point outside stated domain input=\"\n                        + p + \" initial=\" + initial + \" lower=\" + lower + \" upper=\" + upper + \" mean=\" + mean + \" sd=\" + sd);\n            }\n\n            double sameInitial = same.getInitialDomain(p);\n            double sameLower = same.getDomainLowerBound(p);\n            double sameUpper = same.getDomainUpperBound(p);\n\n            double tol = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(initial), Math.abs(sameInitial)));\n            if (Math.abs(initial - sameInitial) > tol) {\n                throw new RuntimeException(\"[oracle:normal-identical-initial-helper] consistency violation: identically constructed normal distributions disagree on getInitialDomain input=\"\n                        + p + \" lhs=\" + initial + \" rhs=\" + sameInitial + \" mean=\" + mean + \" sd=\" + sd);\n            }\n\n            tol = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(lower), Math.abs(sameLower)));\n            if (Math.abs(lower - sameLower) > tol) {\n                throw new RuntimeException(\"[oracle:normal-identical-lower-helper] consistency violation: identically constructed normal distributions disagree on getDomainLowerBound input=\"\n                        + p + \" lhs=\" + lower + \" rhs=\" + sameLower + \" mean=\" + mean + \" sd=\" + sd);\n            }\n\n            tol = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(upper), Math.abs(sameUpper)));\n            if (Math.abs(upper - sameUpper) > tol) {\n                throw new RuntimeException(\"[oracle:normal-identical-upper-helper] consistency violation: identically constructed normal distributions disagree on getDomainUpperBound input=\"\n                        + p + \" lhs=\" + upper + \" rhs=\" + sameUpper + \" mean=\" + mean + \" sd=\" + sd);\n            }\n\n            double sameQ = same.inverseCumulativeProbability(p);\n            tol = 1.0e-9 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(sameQ)));\n            if (Math.abs(q - sameQ) > tol) {\n                throw new RuntimeException(\"[oracle:normal-identical-inverse-helper-path] consistency violation: fresh identical NormalDistributionImpl receiver reports a different inverse-CDF quantile input=\"\n                        + p + \" lhs=\" + q + \" rhs=\" + sameQ + \" mean=\" + mean + \" sd=\" + sd);\n            }\n        } catch (org.apache.commons.math.MathException t) {\n            if (isRootCause(t)) {\n                throw new RuntimeException(t);\n            }\n            return;\n        } catch (IllegalArgumentException t) {\n            return;\n        } catch (RuntimeException t) {\n            if (isOracle(t) || isRootCause(t)) {\n                throw t;\n            }\n            return;\n        } catch (Throwable t) {\n            return;\n        }\n    }",
        "public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {\n        /*\n         * ANCHOR: exact regression from NormalDistributionTest.testMath280.\n         * Contract asserted: inverseCumulativeProbability(p) returns the quantile x whose\n         * cumulativeProbability(x) is p. For N(0,1), p=0.9772498680518209 is CDF(2.0).\n         * On the buggy build, the real AbstractContinuousDistribution path rejects a\n         * bracket whose upper endpoint is exactly a root and throws MathException.\n         */\n        try {\n            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);\n            double q = normal.inverseCumulativeProbability(0.9772498680518209);\n            if (Math.abs(q - 2.0) > 1.0e-12) {\n                throw new RuntimeException(\"[oracle:normal-anchor-endpoint-root-regression] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=\" + q + \" rhs=2.0\");\n            }\n        } catch (org.apache.commons.math.MathException t) {\n            if (isRootCause(t)) {\n                throw new RuntimeException(t);\n            }\n            return;\n        } catch (IllegalArgumentException t) {\n            return;\n        } catch (RuntimeException t) {\n            if (isOracle(t) || isRootCause(t)) {\n                throw t;\n            }\n            return;\n        } catch (Throwable t) {\n            return;\n        }\n\n        /*\n         * EXPLORE / strategy (b): consistency cross-check on a masked helper path.\n         *\n         * The shown inverse-CDF implementation brackets by expanding one unit from\n         * getInitialDomain(p). For NormalDistributionImpl on the upper half, a probability\n         * constructed as CDF(getInitialDomain(p)+1) makes the first expanded upper bracket\n         * endpoint itself the exact root. A correct implementation must accept that endpoint\n         * root and return a quantile whose CDF is the original probability.\n         *\n         * Independent post-condition: AbstractDistribution defines interval probability as\n         * cumulativeProbability(x0, x1) == CDF(x1) - CDF(x0). Around the same helper-derived\n         * endpoint, the interval API and endpoint-CDF recomposition must agree. A patch that\n         * merely masks the top-level throw while leaving the endpoint/root helper path wrong\n         * can still violate one of these observable relations.\n         */\n        double mean = data.consumeInt(-2000, 2000) / 100.0;\n        double sd = data.consumeInt(50, 5000) / 1000.0;\n\n        try {\n            NormalDistributionImpl dist = new NormalDistributionImpl(mean, sd);\n            NormalDistributionImpl twin = new NormalDistributionImpl(mean, sd);\n\n            double seedProbability = 0.75;\n            double initial = dist.getInitialDomain(seedProbability);\n            double lower = dist.getDomainLowerBound(seedProbability);\n            double upper = dist.getDomainUpperBound(seedProbability);\n\n            if (Double.isNaN(initial) || Double.isNaN(lower) || Double.isNaN(upper)\n                    || Double.isInfinite(initial) || initial < lower || initial > upper) {\n                return;\n            }\n\n            double endpointRootX = initial + 1.0;\n            double p = dist.cumulativeProbability(endpointRootX);\n\n            if (!(p > 1.0e-8 && p < 1.0 - 1.0e-8)\n                    || Double.isNaN(p) || Double.isInfinite(p)) {\n                return;\n            }\n\n            double actualInitial = dist.getInitialDomain(p);\n            double actualUpper = dist.getDomainUpperBound(p);\n            double actualLower = dist.getDomainLowerBound(p);\n\n            if (Double.isNaN(actualInitial) || Double.isNaN(actualLower) || Double.isNaN(actualUpper)\n                    || Double.isInfinite(actualInitial)\n                    || actualInitial < actualLower || actualInitial > actualUpper) {\n                throw new RuntimeException(\"[oracle:normal-endpoint-root-helper-bounds-consistency] consistency violation: inverse-CDF helper initial point outside stated bounds input=\"\n                        + p + \" initial=\" + actualInitial + \" lower=\" + actualLower + \" upper=\" + actualUpper\n                        + \" mean=\" + mean + \" sd=\" + sd);\n            }\n\n            double q = dist.inverseCumulativeProbability(p);\n\n            double recoveryTolerance = 8.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(endpointRootX)));\n            if (Math.abs(q - endpointRootX) > recoveryTolerance) {\n                throw new RuntimeException(\"[oracle:normal-endpoint-bracket-root-recovery] metamorphic violation: inverseCDF(CDF(helperInitial+1)) did not recover the constructed endpoint root input=\"\n                        + p + \" lhs=\" + q + \" rhs=\" + endpointRootX\n                        + \" helperInitial=\" + initial + \" mean=\" + mean + \" sd=\" + sd);\n            }\n\n            double roundTrip = dist.cumulativeProbability(q);\n            if (Math.abs(roundTrip - p) > 5.0e-7) {\n                throw new RuntimeException(\"[oracle:normal-endpoint-bracket-root-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees for helper-derived endpoint root input=\"\n                        + p + \" lhs=\" + roundTrip + \" rhs=\" + p\n                        + \" q=\" + q + \" helperInitial=\" + initial + \" mean=\" + mean + \" sd=\" + sd);\n            }\n\n            double twinQ = twin.inverseCumulativeProbability(p);\n            double twinTolerance = 8.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(twinQ)));\n            if (Math.abs(q - twinQ) > twinTolerance) {\n                throw new RuntimeException(\"[oracle:normal-endpoint-root-twin-receiver-consistency] consistency violation: identically constructed receiver disagrees on helper-derived endpoint-root inverseCDF input=\"\n                        + p + \" lhs=\" + q + \" rhs=\" + twinQ\n                        + \" helperInitial=\" + initial + \" mean=\" + mean + \" sd=\" + sd);\n            }\n\n            double left = Math.min(actualInitial, q);\n            double right = Math.max(actualInitial, q);\n            if (right > left) {\n                double intervalByApi = dist.cumulativeProbability(left, right);\n                double intervalByDifference = dist.cumulativeProbability(right) - dist.cumulativeProbability(left);\n                double intervalTolerance = 2.0e-10 + 2.0e-10 * Math.max(1.0, Math.max(Math.abs(intervalByApi), Math.abs(intervalByDifference)));\n                if (Math.abs(intervalByApi - intervalByDifference) > intervalTolerance) {\n                    throw new RuntimeException(\"[oracle:normal-endpoint-root-interval-recomposition] consistency violation: interval probability around helper-derived inverse endpoint disagrees with endpoint CDF recomposition input=\"\n                            + p + \" lhs=\" + intervalByApi + \" rhs=\" + intervalByDifference\n                            + \" left=\" + left + \" right=\" + right + \" q=\" + q\n                            + \" helperInitial=\" + actualInitial + \" mean=\" + mean + \" sd=\" + sd);\n                }\n            }\n        } catch (org.apache.commons.math.MathException t) {\n            if (isRootCause(t)) {\n                throw new RuntimeException(t);\n            }\n            return;\n        } catch (IllegalArgumentException t) {\n            return;\n        } catch (RuntimeException t) {\n            if (isOracle(t) || isRootCause(t)) {\n                throw t;\n            }\n            return;\n        } catch (Throwable t) {\n            return;\n        }\n    }",
        "public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {\n        /*\n         * ANCHOR: exact regression from NormalDistributionTest.testMath280.\n         * The documented inverse-CDF contract requires inverseCumulativeProbability(p)\n         * to return the quantile whose cumulative probability is p.  For the standard\n         * normal distribution, p=0.9772498680518209 is CDF(2.0).  On the buggy build\n         * the real production path through NormalDistributionImpl ->\n         * AbstractContinuousDistribution.inverseCumulativeProbability ->\n         * UnivariateRealSolverUtils.bracket throws MathException because an endpoint\n         * root f(b)==0 is rejected as non-bracketing.\n         */\n        try {\n            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);\n            double q = normal.inverseCumulativeProbability(0.9772498680518209);\n            if (Math.abs(q - 2.0) > 1.0e-12) {\n                throw new RuntimeException(\"[oracle:normal-anchor-known-quantile-symmetric-interval] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=\" + q + \" rhs=2.0\");\n            }\n        } catch (org.apache.commons.math.MathException t) {\n            if (isRootCause(t)) {\n                throw new RuntimeException(t);\n            }\n            return;\n        } catch (IllegalArgumentException t) {\n            return;\n        } catch (RuntimeException t) {\n            if (isOracle(t) || isRootCause(t)) {\n                throw t;\n            }\n            return;\n        } catch (Throwable t) {\n            return;\n        }\n\n        /*\n         * EXPLORE / strategy (b): consistency cross-check on a masked helper-derived\n         * quantity, using only real library calls.\n         *\n         * Contract / invariant asserted:\n         *  - NormalDistributionImpl represents a normal distribution with the configured\n         *    mean and standard deviation.\n         *  - inverseCumulativeProbability(p) returns a quantile q whose cumulative\n         *    probability is p.\n         *  - A normal distribution is symmetric about its mean. Therefore, for any\n         *    non-degenerate interval [a, mean] and its mirror [mean, 2*mean-a], the two\n         *    interval probabilities must agree.\n         *\n         * Why this catches a throw-deleting patch:\n         * The seed failure happens when the inverse-CDF bracketing helper reaches a root\n         * exactly at an endpoint. A patch that merely suppresses the ConvergenceException\n         * can return a plausible but wrong endpoint or leave the helper search geometry\n         * inconsistent. We therefore obtain q from the real inverse-CDF path, mirror it\n         * through the distribution's own mean, and compare the probability mass on the two\n         * mirrored intervals using the distribution's real cumulativeProbability(x0,x1)\n         * API. This is outside the already-covered round-trip/helper-bound families.\n         */\n        double mean = data.consumeInt(-5000, 5000) / 100.0;\n        double sd = data.consumeInt(50, 3000) / 1000.0;\n        boolean highSide = data.consumeBoolean();\n\n        try {\n            NormalDistributionImpl dist = new NormalDistributionImpl(mean, sd);\n\n            /*\n             * Build a probability from the concrete receiver's own helper summaries.\n             * This deliberately steers the same real inverse-CDF bracketing path toward\n             * values near the endpoint-root pattern without hand-building any function or\n             * subclass: p = CDF(initial +/- 1), with the sign chosen so p lies on the\n             * corresponding side of the mean.\n             */\n            double probeP = highSide ? 0.75 : 0.25;\n            double initial = dist.getInitialDomain(probeP);\n            double x = initial + (highSide ? 1.0 : -1.0);\n            double p = dist.cumulativeProbability(x);\n\n            if (Double.isNaN(p) || Double.isInfinite(p) || !(p > 1.0e-9 && p < 1.0 - 1.0e-9)) {\n                return;\n            }\n\n            double q = dist.inverseCumulativeProbability(p);\n            double mirror = 2.0 * mean - q;\n\n            if (Double.isNaN(q) || Double.isInfinite(q) || Double.isNaN(mirror) || Double.isInfinite(mirror)) {\n                return;\n            }\n\n            double left = Math.min(q, mirror);\n            double right = Math.max(q, mirror);\n\n            if (!(left < mean && mean < right)) {\n                return;\n            }\n\n            double massLeft = dist.cumulativeProbability(left, mean);\n            double massRight = dist.cumulativeProbability(mean, right);\n\n            double intervalTolerance = 5.0e-8 + 5.0e-8 * Math.max(1.0, Math.max(Math.abs(massLeft), Math.abs(massRight)));\n            if (Math.abs(massLeft - massRight) > intervalTolerance) {\n                throw new RuntimeException(\"[oracle:normal-symmetric-interval-mass-around-inverse] metamorphic violation: mirrored interval probabilities around the normal mean disagree after inverse-CDF helper path input=\"\n                        + p + \" lhs=\" + massLeft + \" rhs=\" + massRight\n                        + \" q=\" + q + \" mirror=\" + mirror + \" mean=\" + mean + \" sd=\" + sd\n                        + \" initial=\" + initial + \" constructedX=\" + x);\n            }\n\n            /*\n             * Independent recomputation through a fresh, identically constructed receiver:\n             * both real objects summarize the same distribution and the same mirrored\n             * intervals, so their interval masses must agree. This is a consistency check\n             * on reachable helper/output state rather than a hard-coded reference model.\n             */\n            NormalDistributionImpl fresh = new NormalDistributionImpl(mean, sd);\n            double freshLeft = fresh.cumulativeProbability(left, mean);\n            double freshRight = fresh.cumulativeProbability(mean, right);\n\n            double freshTolerance = 5.0e-10 + 5.0e-10 * Math.max(1.0, Math.max(Math.abs(massLeft), Math.abs(freshLeft)));\n            if (Math.abs(massLeft - freshLeft) > freshTolerance) {\n                throw new RuntimeException(\"[oracle:normal-fresh-receiver-left-symmetric-interval-mass] consistency violation: fresh identical receiver disagrees on left mirrored interval mass after inverse-CDF path input=\"\n                        + p + \" lhs=\" + massLeft + \" rhs=\" + freshLeft\n                        + \" left=\" + left + \" mean=\" + mean + \" q=\" + q + \" sd=\" + sd);\n            }\n\n            freshTolerance = 5.0e-10 + 5.0e-10 * Math.max(1.0, Math.max(Math.abs(massRight), Math.abs(freshRight)));\n            if (Math.abs(massRight - freshRight) > freshTolerance) {\n                throw new RuntimeException(\"[oracle:normal-fresh-receiver-right-symmetric-interval-mass] consistency violation: fresh identical receiver disagrees on right mirrored interval mass after inverse-CDF path input=\"\n                        + p + \" lhs=\" + massRight + \" rhs=\" + freshRight\n                        + \" right=\" + right + \" mean=\" + mean + \" q=\" + q + \" sd=\" + sd);\n            }\n        } catch (org.apache.commons.math.MathException t) {\n            if (isRootCause(t)) {\n                throw new RuntimeException(t);\n            }\n            return;\n        } catch (IllegalArgumentException t) {\n            return;\n        } catch (RuntimeException t) {\n            if (isOracle(t) || isRootCause(t)) {\n                throw t;\n            }\n            return;\n        } catch (Throwable t) {\n            return;\n        }\n    }",
        "public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {\n        /*\n         * ANCHOR: exact regression from NormalDistributionTest.testMath280.\n         * Contract asserted: inverseCumulativeProbability(p) returns the quantile whose\n         * cumulative probability is p. For the standard normal distribution,\n         * p=0.9772498680518209 is CDF(2.0). This drives the real public\n         * NormalDistribution API through NormalDistributionImpl and the production\n         * AbstractContinuousDistribution inverse-CDF bracketing path.\n         */\n        try {\n            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);\n            double q = normal.inverseCumulativeProbability(0.9772498680518209);\n            if (Math.abs(q - 2.0) > 1.0e-12) {\n                throw new RuntimeException(\"[oracle:normal-anchor-known-quantile-stateful-helper] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=\" + q + \" rhs=2.0\");\n            }\n        } catch (org.apache.commons.math.MathException t) {\n            if (isRootCause(t)) {\n                throw new RuntimeException(t);\n            }\n            return;\n        } catch (IllegalArgumentException t) {\n            return;\n        } catch (RuntimeException t) {\n            if (isOracle(t) || isRootCause(t)) {\n                throw t;\n            }\n            return;\n        } catch (Throwable t) {\n            return;\n        }\n\n        /*\n         * EXPLORE / strategy (b): consistency cross-check on real helper quantities after\n         * receiver state changes.\n         *\n         * Documented guarantees used:\n         *  - NormalDistributionImpl is parameterized by mean and standard deviation; after\n         *    setMean/setStandardDeviation, the receiver represents the distribution with\n         *    those parameters.\n         *  - inverseCumulativeProbability(p) returns a quantile q whose CDF is p.\n         *  - getInitialDomain/getDomainLowerBound/getDomainUpperBound are the same real\n         *    receiver's helper summaries for the inverse-CDF search, so a mutated receiver\n         *    and a fresh receiver with the same final parameters must report the same\n         *    summaries and the same inverse result.\n         *\n         * A throw-deleting or seed-special-casing patch can make the original public call\n         * stop throwing while leaving cached or state-dependent helper values stale after\n         * parameter mutation. These checks compare the mutated receiver against an\n         * independently constructed real receiver, not against a hand-written model.\n         */\n        double initialMean = data.consumeInt(-10000, 10000) / 100.0;\n        double initialSd = data.consumeInt(1, 10000) / 1000.0;\n        double mutatedMean = data.consumeInt(-10000, 10000) / 100.0;\n        double mutatedSd = data.consumeInt(1, 10000) / 1000.0;\n        int side = data.consumeBoolean() ? 1 : -1;\n        double z = side * (1.0 + data.consumeInt(0, 5000) / 1000.0);\n\n        try {\n            NormalDistributionImpl mutated = new NormalDistributionImpl(initialMean, initialSd);\n\n            if (data.consumeBoolean()) {\n                mutated.setMean(mutatedMean);\n                mutated.setStandardDeviation(mutatedSd);\n            } else {\n                mutated.setStandardDeviation(mutatedSd);\n                mutated.setMean(mutatedMean);\n            }\n\n            NormalDistributionImpl fresh = new NormalDistributionImpl(mutatedMean, mutatedSd);\n\n            double x = mutatedMean + mutatedSd * z;\n            double pFromMutated = mutated.cumulativeProbability(x);\n            double pFromFresh = fresh.cumulativeProbability(x);\n\n            if (!(pFromMutated > 1.0e-10 && pFromMutated < 1.0 - 1.0e-10)\n                    || !(pFromFresh > 1.0e-10 && pFromFresh < 1.0 - 1.0e-10)\n                    || Double.isNaN(pFromMutated) || Double.isNaN(pFromFresh)\n                    || Double.isInfinite(pFromMutated) || Double.isInfinite(pFromFresh)) {\n                return;\n            }\n\n            double cdfTolerance = 2.0e-12 + 2.0e-12 * Math.max(1.0, Math.max(Math.abs(pFromMutated), Math.abs(pFromFresh)));\n            if (Math.abs(pFromMutated - pFromFresh) > cdfTolerance) {\n                throw new RuntimeException(\"[oracle:normal-mutated-vs-fresh-cdf-parameter-consistency] consistency violation: mutated receiver CDF disagrees with fresh receiver using same final parameters input=\"\n                        + x + \" lhs=\" + pFromMutated + \" rhs=\" + pFromFresh\n                        + \" initialMean=\" + initialMean + \" initialSd=\" + initialSd\n                        + \" mutatedMean=\" + mutatedMean + \" mutatedSd=\" + mutatedSd + \" z=\" + z);\n            }\n\n            double qMutated = mutated.inverseCumulativeProbability(pFromMutated);\n            double qFresh = fresh.inverseCumulativeProbability(pFromMutated);\n\n            double inverseTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(qMutated), Math.abs(qFresh)));\n            if (Math.abs(qMutated - qFresh) > inverseTolerance) {\n                throw new RuntimeException(\"[oracle:normal-mutated-vs-fresh-inverse-state-consistency] consistency violation: mutated receiver inverseCDF disagrees with fresh receiver using same final parameters input=\"\n                        + pFromMutated + \" lhs=\" + qMutated + \" rhs=\" + qFresh\n                        + \" initialMean=\" + initialMean + \" initialSd=\" + initialSd\n                        + \" mutatedMean=\" + mutatedMean + \" mutatedSd=\" + mutatedSd + \" x=\" + x + \" z=\" + z);\n            }\n\n            double recoveryTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(qMutated), Math.abs(x)));\n            if (Math.abs(qMutated - x) > recoveryTolerance) {\n                throw new RuntimeException(\"[oracle:normal-mutated-receiver-inverse-recovers-own-cdf] metamorphic violation: mutated receiver inverseCDF(CDF(x)) failed to recover constructed valid quantile input=\"\n                        + pFromMutated + \" lhs=\" + qMutated + \" rhs=\" + x\n                        + \" initialMean=\" + initialMean + \" initialSd=\" + initialSd\n                        + \" mutatedMean=\" + mutatedMean + \" mutatedSd=\" + mutatedSd + \" z=\" + z);\n            }\n\n            double initialMutated = mutated.getInitialDomain(pFromMutated);\n            double initialFresh = fresh.getInitialDomain(pFromMutated);\n            double lowerMutated = mutated.getDomainLowerBound(pFromMutated);\n            double lowerFresh = fresh.getDomainLowerBound(pFromMutated);\n            double upperMutated = mutated.getDomainUpperBound(pFromMutated);\n            double upperFresh = fresh.getDomainUpperBound(pFromMutated);\n\n            double helperTolerance = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(initialMutated), Math.abs(initialFresh)));\n            if (Math.abs(initialMutated - initialFresh) > helperTolerance) {\n                throw new RuntimeException(\"[oracle:normal-mutated-vs-fresh-initial-domain-state-consistency] consistency violation: mutated receiver getInitialDomain disagrees with fresh receiver using same final parameters input=\"\n                        + pFromMutated + \" lhs=\" + initialMutated + \" rhs=\" + initialFresh\n                        + \" initialMean=\" + initialMean + \" initialSd=\" + initialSd\n                        + \" mutatedMean=\" + mutatedMean + \" mutatedSd=\" + mutatedSd);\n            }\n\n            helperTolerance = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(lowerMutated), Math.abs(lowerFresh)));\n            if (Math.abs(lowerMutated - lowerFresh) > helperTolerance) {\n                throw new RuntimeException(\"[oracle:normal-mutated-vs-fresh-lower-domain-state-consistency] consistency violation: mutated receiver getDomainLowerBound disagrees with fresh receiver using same final parameters input=\"\n                        + pFromMutated + \" lhs=\" + lowerMutated + \" rhs=\" + lowerFresh\n                        + \" initialMean=\" + initialMean + \" initialSd=\" + initialSd\n                        + \" mutatedMean=\" + mutatedMean + \" mutatedSd=\" + mutatedSd);\n            }\n\n            helperTolerance = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(upperMutated), Math.abs(upperFresh)));\n            if (Math.abs(upperMutated - upperFresh) > helperTolerance) {\n                throw new RuntimeException(\"[oracle:normal-mutated-vs-fresh-upper-domain-state-consistency] consistency violation: mutated receiver getDomainUpperBound disagrees with fresh receiver using same final parameters input=\"\n                        + pFromMutated + \" lhs=\" + upperMutated + \" rhs=\" + upperFresh\n                        + \" initialMean=\" + initialMean + \" initialSd=\" + initialSd\n                        + \" mutatedMean=\" + mutatedMean + \" mutatedSd=\" + mutatedSd);\n            }\n\n            if (Double.isNaN(initialMutated) || Double.isNaN(lowerMutated) || Double.isNaN(upperMutated)\n                    || initialMutated < lowerMutated || initialMutated > upperMutated) {\n                throw new RuntimeException(\"[oracle:normal-mutated-helper-initial-within-mutated-bounds] consistency violation: mutated receiver initial inverse-CDF search point outside its own stated bounds input=\"\n                        + pFromMutated + \" initial=\" + initialMutated + \" lower=\" + lowerMutated + \" upper=\" + upperMutated\n                        + \" initialMean=\" + initialMean + \" initialSd=\" + initialSd\n                        + \" mutatedMean=\" + mutatedMean + \" mutatedSd=\" + mutatedSd);\n            }\n        } catch (org.apache.commons.math.MathException t) {\n            if (isRootCause(t)) {\n                throw new RuntimeException(t);\n            }\n            return;\n        } catch (IllegalArgumentException t) {\n            return;\n        } catch (RuntimeException t) {\n            if (isOracle(t) || isRootCause(t)) {\n                throw t;\n            }\n            return;\n        } catch (Throwable t) {\n            return;\n        }\n    }"
      ],
      "xref_names": [
        "[org.apache.commons.math.distribution.FuzzHarness].fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider)",
        "[org.apache.commons.math.distribution.FuzzHarness].fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider)",
        "[org.apache.commons.math.distribution.FuzzHarness].fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider)",
        "[org.apache.commons.math.distribution.FuzzHarness].fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider)"
      ],
      "reachable_edges": [
        [
          "[org.apache.commons.math.distribution.NormalDistributionImpl].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,float,float)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.analysis.UnivariateRealFunction].<init>()"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainLowerBound(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainUpperBound(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getInitialDomain(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.analysis.UnivariateRealFunction].value(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "Math.abs(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.analysis.UnivariateRealFunction].value(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "Math.abs(double)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.MathException].<init>(org.apache.commons.math.distribution.AbstractContinuousDistribution)"
        ],
        [
          "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].solve(org.apache.commons.math.analysis.UnivariateRealFunction)"
        ],
        [
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)",
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)"
        ]
      ],
      "reachable_depth": {
        "[org.apache.commons.math.distribution.NormalDistributionImpl].inverseCumulativeProbability(double)": 0,
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)": 1,
        "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,float,float)": 2,
        "[org.apache.commons.math.analysis.UnivariateRealFunction].<init>()": 2,
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainLowerBound(double)": 2,
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainUpperBound(double)": 2,
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getInitialDomain(double)": 2,
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)": 2,
        "[org.apache.commons.math.analysis.UnivariateRealFunction].value(double)": 2,
        "Math.abs(double)": 2,
        "[org.apache.commons.math.MathException].<init>(org.apache.commons.math.distribution.AbstractContinuousDistribution)": 2,
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].solve(org.apache.commons.math.analysis.UnivariateRealFunction)": 2,
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)": 3
      },
      "reachable": [
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
        "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,float,float)",
        "[org.apache.commons.math.analysis.UnivariateRealFunction].<init>()",
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainLowerBound(double)",
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainUpperBound(double)",
        "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getInitialDomain(double)",
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)",
        "[org.apache.commons.math.analysis.UnivariateRealFunction].value(double)",
        "Math.abs(double)",
        "[org.apache.commons.math.MathException].<init>(org.apache.commons.math.distribution.AbstractContinuousDistribution)",
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].solve(org.apache.commons.math.analysis.UnivariateRealFunction)",
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)"
      ],
      "related_callees": [],
      "field_siblings": []
    },
    {
      "func_name": "bracket",
      "func_signature": "public static double[] bracket(UnivariateRealFunction function, double initial, double lowerBound, double upperBound, int maximumIterations) throws ConvergenceException, FunctionEvaluationException",
      "func_source": "    public static double[] bracket(UnivariateRealFunction function,\n            double initial, double lowerBound, double upperBound, \n            int maximumIterations) throws ConvergenceException, \n            FunctionEvaluationException {\n        \n        if (function == null) {\n            throw MathRuntimeException.createIllegalArgumentException(\"function is null\");\n        }\n        if (maximumIterations <= 0)  {\n            throw MathRuntimeException.createIllegalArgumentException(\n                  \"bad value for maximum iterations number: {0}\", maximumIterations);\n        }\n        if (initial < lowerBound || initial > upperBound || lowerBound >= upperBound) {\n            throw MathRuntimeException.createIllegalArgumentException(\n                  \"invalid bracketing parameters:  lower bound={0},  initial={1}, upper bound={2}\",\n                  lowerBound, initial, upperBound);\n        }\n        double a = initial;\n        double b = initial;\n        double fa;\n        double fb;\n        int numIterations = 0 ;\n    \n        do {\n            a = Math.max(a - 1.0, lowerBound);\n            b = Math.min(b + 1.0, upperBound);\n            fa = function.value(a);\n            \n            fb = function.value(b);\n            numIterations++ ;\n        } while ((fa * fb > 0.0) && (numIterations < maximumIterations) && \n                ((a > lowerBound) || (b < upperBound)));\n   \n        if (fa * fb >= 0.0 ) {\n            throw new ConvergenceException(\n                      \"number of iterations={0}, maximum iterations={1}, \" +\n                      \"initial={2}, lower bound={3}, upper bound={4}, final a value={5}, \" +\n                      \"final b value={6}, f(a)={7}, f(b)={8}\",\n                      numIterations, maximumIterations, initial,\n                      lowerBound, upperBound, a, b, fa, fb);\n        }\n        \n        return new double[]{a, b};\n    }",
      "func_class": "UnivariateRealSolverUtils",
      "func_class_fq": "org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils",
      "func_param_types": [
        "UnivariateRealFunction",
        "double",
        "double",
        "double",
        "int"
      ],
      "fi_name": "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
      "overload_types": [
        [
          "UnivariateRealFunction",
          "double",
          "double",
          "double"
        ],
        [
          "UnivariateRealFunction",
          "double",
          "double",
          "double",
          "int"
        ]
      ],
      "xrefs": [],
      "xref_names": [],
      "reachable_edges": [
        [
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
          "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String)"
        ],
        [
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
          "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,int)"
        ],
        [
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
          "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,double,double)"
        ],
        [
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
          "Math.max(float,double)"
        ],
        [
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
          "Math.min(float,double)"
        ],
        [
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
          "[org.apache.commons.math.analysis.UnivariateRealFunction].value(org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)"
        ],
        [
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
          "[org.apache.commons.math.analysis.UnivariateRealFunction].value(org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)"
        ],
        [
          "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
          "[org.apache.commons.math.ConvergenceException].<init>(String,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,int,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,double,double)"
        ],
        [
          "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String)",
          "[org.apache.commons.math.MathRuntimeException].buildMessage(org.apache.commons.math.MathRuntimeException,String,Object[])"
        ],
        [
          "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String)",
          "[IllegalArgumentException].<init>(String)"
        ]
      ],
      "reachable_depth": {
        "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)": 0,
        "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String)": 1,
        "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,int)": 1,
        "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,double,double)": 1,
        "Math.max(float,double)": 1,
        "Math.min(float,double)": 1,
        "[org.apache.commons.math.analysis.UnivariateRealFunction].value(org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)": 1,
        "[org.apache.commons.math.ConvergenceException].<init>(String,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,int,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,double,double)": 1,
        "[org.apache.commons.math.MathRuntimeException].buildMessage(org.apache.commons.math.MathRuntimeException,String,Object[])": 2,
        "[IllegalArgumentException].<init>(String)": 2
      },
      "reachable": [
        "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String)",
        "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,int)",
        "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,double,double)",
        "Math.max(float,double)",
        "Math.min(float,double)",
        "[org.apache.commons.math.analysis.UnivariateRealFunction].value(org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)",
        "[org.apache.commons.math.ConvergenceException].<init>(String,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,int,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,double,double)",
        "[org.apache.commons.math.MathRuntimeException].buildMessage(org.apache.commons.math.MathRuntimeException,String,Object[])",
        "[IllegalArgumentException].<init>(String)"
      ],
      "related_callees": [],
      "field_siblings": []
    }
  ],
  "package": "org.apache.commons.math.distribution",
  "root_cause_reachable": [
    "MathRuntimeException.createIllegalArgumentException(String, double, float, float)",
    "UnivariateRealFunction.<init>",
    "AbstractContinuousDistribution.getDomainLowerBound",
    "AbstractContinuousDistribution.getDomainUpperBound",
    "AbstractContinuousDistribution.getInitialDomain",
    "UnivariateRealSolverUtils.bracket",
    "UnivariateRealFunction.value",
    "MathException.<init>",
    "UnivariateRealSolverUtils.solve",
    "AbstractIntegerDistribution.cumulativeProbability",
    "MathRuntimeException.createIllegalArgumentException(String)",
    "MathRuntimeException.createIllegalArgumentException(String, int)",
    "ConvergenceException.<init>",
    "MathRuntimeException.buildMessage"
  ],
  "neighbourhood_notes": [],
  "source_imports": [
    "import java.io.Serializable;",
    "import org.apache.commons.math.ConvergenceException;",
    "import org.apache.commons.math.FunctionEvaluationException;",
    "import org.apache.commons.math.MathException;",
    "import org.apache.commons.math.MathRuntimeException;",
    "import org.apache.commons.math.analysis.UnivariateRealFunction;",
    "import org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils;",
    "import org.apache.commons.math.MaxIterationsExceededException;",
    "import org.apache.commons.math.special.Erf;"
  ],
  "reachable_edges": [
    [
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,float,float)"
    ],
    [
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "[org.apache.commons.math.analysis.UnivariateRealFunction].<init>()"
    ],
    [
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainLowerBound(double)"
    ],
    [
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainUpperBound(double)"
    ],
    [
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getInitialDomain(double)"
    ],
    [
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)"
    ],
    [
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "[org.apache.commons.math.analysis.UnivariateRealFunction].value(double)"
    ],
    [
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "Math.abs(double)"
    ],
    [
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "[org.apache.commons.math.MathException].<init>(org.apache.commons.math.distribution.AbstractContinuousDistribution)"
    ],
    [
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)",
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].solve(org.apache.commons.math.analysis.UnivariateRealFunction)"
    ],
    [
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)",
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)"
    ],
    [
      "[org.apache.commons.math.distribution.NormalDistributionImpl].inverseCumulativeProbability(double)",
      "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)"
    ],
    [
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
      "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String)"
    ],
    [
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
      "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,int)"
    ],
    [
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
      "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,double,double)"
    ],
    [
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
      "Math.max(float,double)"
    ],
    [
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
      "Math.min(float,double)"
    ],
    [
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
      "[org.apache.commons.math.analysis.UnivariateRealFunction].value(org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)"
    ],
    [
      "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)",
      "[org.apache.commons.math.ConvergenceException].<init>(String,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,int,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,double,double)"
    ],
    [
      "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String)",
      "[org.apache.commons.math.MathRuntimeException].buildMessage(org.apache.commons.math.MathRuntimeException,String,Object[])"
    ],
    [
      "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String)",
      "[IllegalArgumentException].<init>(String)"
    ]
  ],
  "reachable_depth": {
    "[org.apache.commons.math.distribution.AbstractContinuousDistribution].inverseCumulativeProbability(double)": 0,
    "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,float,float)": 1,
    "[org.apache.commons.math.analysis.UnivariateRealFunction].<init>()": 1,
    "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainLowerBound(double)": 1,
    "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getDomainUpperBound(double)": 1,
    "[org.apache.commons.math.distribution.AbstractContinuousDistribution].getInitialDomain(double)": 1,
    "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double)": 1,
    "[org.apache.commons.math.analysis.UnivariateRealFunction].value(double)": 1,
    "Math.abs(double)": 1,
    "[org.apache.commons.math.MathException].<init>(org.apache.commons.math.distribution.AbstractContinuousDistribution)": 1,
    "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].solve(org.apache.commons.math.analysis.UnivariateRealFunction)": 1,
    "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)": 2,
    "[org.apache.commons.math.distribution.NormalDistributionImpl].inverseCumulativeProbability(double)": 0,
    "[org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils].bracket(org.apache.commons.math.analysis.UnivariateRealFunction,double,double,double,int)": 0,
    "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String)": 1,
    "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,int)": 1,
    "[org.apache.commons.math.MathRuntimeException].createIllegalArgumentException(String,double,double,double)": 1,
    "Math.max(float,double)": 1,
    "Math.min(float,double)": 1,
    "[org.apache.commons.math.analysis.UnivariateRealFunction].value(org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils)": 1,
    "[org.apache.commons.math.ConvergenceException].<init>(String,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,int,double,double,double,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils,double,double)": 1,
    "[org.apache.commons.math.MathRuntimeException].buildMessage(org.apache.commons.math.MathRuntimeException,String,Object[])": 2,
    "[IllegalArgumentException].<init>(String)": 2
  }
}
```

</details>

---
## [4] 🧠 LLM call — **harness generation** — model `gpt-5.5`
<details><summary>▸ Prompt (2 message(s), ~71,346 chars)</summary>

**[system]**
```
You are an expert Java security engineer who writes Jazzer fuzzing harnesses. Return a single compilable .java file — no markdown fences, no prose outside the file.
```
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.math.distribution` (`package org.apache.commons.math.distribution;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Math_85_buggy`. A patch for the bug shown below is under analysis, but its diff is deliberately NOT shown to you. The functions listed are the ones the bug's failing test implicates (where it throws, or what it calls). Wherever these instructions say "the patched method(s)", "the patched code" or "the patched line", read: these target functions and the fault the failing test exposes in them. Your harness must call those functions so that behaviour is reachable from the fuzz entrypoint.

Patch under analysis: (diff withheld — work from the failing test and the target functions below)

Available imports from the modified file (copy exactly when you need these types):
<source_imports>
import java.io.Serializable;
import org.apache.commons.math.ConvergenceException;
import org.apache.commons.math.FunctionEvaluationException;
import org.apache.commons.math.MathException;
import org.apache.commons.math.MathRuntimeException;
import org.apache.commons.math.analysis.UnivariateRealFunction;
import org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils;
import org.apache.commons.math.MaxIterationsExceededException;
import org.apache.commons.math.special.Erf;
</source_imports>

Function `inverseCumulativeProbability`:
<signature>
public double inverseCumulativeProbability(double p) throws MathException
</signature>
<code>
    public double inverseCumulativeProbability(final double p)
        throws MathException {
        if (p < 0.0 || p > 1.0) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "{0} out of [{1}, {2}] range", p, 0.0, 1.0);
        }

        // by default, do simple root finding using bracketing and default solver.
        // subclasses can override if there is a better method.
        UnivariateRealFunction rootFindingFunction =
            new UnivariateRealFunction() {
            public double value(double x) throws FunctionEvaluationException {
                try {
                    return cumulativeProbability(x) - p;
                } catch (MathException ex) {
                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());
                }
            }
        };
              
        // Try to bracket root, test domain endoints if this fails     
        double lowerBound = getDomainLowerBound(p);
        double upperBound = getDomainUpperBound(p);
        double[] bracket = null;
        try {
            bracket = UnivariateRealSolverUtils.bracket(
                    rootFindingFunction, getInitialDomain(p),
                    lowerBound, upperBound);
        }  catch (ConvergenceException ex) {
            /* 
             * Check domain endpoints to see if one gives value that is within
             * the default solver's defaultAbsoluteAccuracy of 0 (will be the
             * case if density has bounded support and p is 0 or 1).
             * 
             * TODO: expose the default solver, defaultAbsoluteAccuracy as
             * a constant.
             */ 
            if (Math.abs(rootFindingFunction.value(lowerBound)) < 1E-6) {
                return lowerBound;
            }
            if (Math.abs(rootFindingFunction.value(upperBound)) < 1E-6) {
                return upperBound;
            }     
            // Failed bracket convergence was not because of corner solution
            throw new MathException(ex);
        }

        // find root
        double root = UnivariateRealSolverUtils.solve(rootFindingFunction,
                bracket[0],bracket[1]);
        return root;
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
@Override
    public double inverseCumulativeProbability(double p) throws MathException {
        if (p == 0) {
            return 0;
        } else if (p == 1) {
            return 1;
        } else {
            return super.inverseCumulativeProbability(p);
        }
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p)
        throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
        throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return Double.NEGATIVE_INFINITY;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
Methods called by `inverseCumulativeProbability` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="cumulativeProbability" from="AbstractIntegerDistribution.java" abstract="true">
<signature>
abstract public double cumulativeProbability(int x) throws MathException
</signature>
<contract>
    abstract public double cumulativeProbability(int x) throws MathException;
</contract>
<implementation in="AbstractDistribution.java">
    public double cumulativeProbability(double x0, double x1)
        throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        return cumulativeProbability(x1) - cumulativeProbability(x0);
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(double x) throws MathException {
        return cumulativeProbability((int) Math.floor(x));  
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(double x0, double x1)
        throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        if (Math.floor(x0) < x0) {
            return cumulativeProbability(((int) Math.floor(x0)) + 1,
               (int) Math.floor(x1)); // don't want to count mass below x0
        } else { // x0 is mathematical integer, so use as is
            return cumulativeProbability((int) Math.floor(x0),
                (int) Math.floor(x1)); 
        }
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(int x0, int x1) throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        return cumulativeProbability(x1) - cumulativeProbability(x0 - 1);
    }
</implementation>
</callee>
<callee name="getDomainLowerBound" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getDomainLowerBound(double p)
</signature>
<contract>
    protected abstract double getDomainLowerBound(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        return 0;
    }
</implementation>
<implementation in="BinomialDistributionImpl.java">
    protected int getDomainLowerBound(double p) {
        return -1;
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        double ret;

        if (p < .5) {
            ret = -Double.MAX_VALUE;
        } else {
            ret = getMedian();
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        return Double.MIN_VALUE * getGamma().getBeta();
    }
</implementation>
</callee>
<callee name="getDomainUpperBound" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getDomainUpperBound(double p)
</signature>
<contract>
    protected abstract double getDomainUpperBound(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        return 1;
    }
</implementation>
<implementation in="BinomialDistributionImpl.java">
    protected int getDomainUpperBound(double p) {
        return getNumberOfTrials();
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        double ret;

        if (p < .5) {
            ret = getMedian();
        } else {
            ret = Double.MAX_VALUE;
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        // NOTE: chi squared is skewed to the left
        // NOTE: therefore, P(X < &mu;) > .5

        double ret;

        if (p < .5) {
            // use mean
            ret = getDegreesOfFreedom();
        } else {
            // use max
            ret = Double.MAX_VALUE;
        }
        
        return ret;
    }
</implementation>
</callee>
<callee name="getInitialDomain" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getInitialDomain(double p)
</signature>
<contract>
    protected abstract double getInitialDomain(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getInitialDomain(double p) {
        return p;
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getInitialDomain(double p) {
        double ret;

        if (p < .5) {
            ret = getMedian() - getScale();
        } else if (p > .5) {
            ret = getMedian() + getScale();
        } else {
            ret = getMedian();
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getInitialDomain(double p) {
        // NOTE: chi squared is skewed to the left
        // NOTE: therefore, P(X < &mu;) > .5
        
        double ret;

        if (p < .5) {
            // use 1/2 mean
            ret = getDegreesOfFreedom() * .5;
        } else {
            // use mean
            ret = getDegreesOfFreedom();
        }
        
        return ret;
    }
</implementation>
<implementation in="ExponentialDistributionImpl.java">
    protected double getInitialDomain(double p) {
        // TODO: try to improve on this estimate
        // TODO: what should really happen here is not derive from AbstractContinuousDistribution
        // TODO: because the inverse cumulative distribution is simple.
        // Exponential is skewed to the left, therefore, P(X < &mu;) > .5
        if (p < .5) {
            // use 1/2 mean
            return getMean() * .5;
        } else {
            // use mean
            return getMean();
        }
    }
</implementation>
</callee>
<callee name="value" from="AbstractContinuousDistribution.java">
<signature>
public double value(double x) throws FunctionEvaluationException
</signature>
<code>
            public double value(double x) throws FunctionEvaluationException {
                try {
                    return cumulativeProbability(x) - p;
                } catch (MathException ex) {
                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());
                }
            }
</code>
</callee>

Function `inverseCumulativeProbability`:
<signature>
public double inverseCumulativeProbability(double p) throws MathException
</signature>
<code>
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return Double.NEGATIVE_INFINITY;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         *
         * Contract asserted by the failing test and by inverseCumulativeProbability:
         * the returned quantile q must satisfy CDF(q) ~= p. For the standard normal
         * distribution, p=0.9772498680518209 is CDF(2.0). This drives the real public
         * NormalDistribution API through NormalDistributionImpl and the production
         * AbstractContinuousDistribution inverse-CDF bracketing path. On the buggy build,
         * UnivariateRealSolverUtils.bracket rejects the endpoint root f(b)==0 and the
         * call throws MathException from AbstractContinuousDistribution.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-math280] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
            double pAgain = normal.cumulativeProbability(q);
            if (Math.abs(pAgain - 0.9772498680518209) > 1.0e-10) {
                throw new RuntimeException("[oracle:normal-anchor-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees input=0.9772498680518209 lhs=" + pAgain + " rhs=0.9772498680518209 q=" + q);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE, strategy (b): consistency cross-check on masked helper quantities.
         *
         * Documented guarantee asserted: inverseCumulativeProbability(p) returns a
         * quantile q whose cumulative probability is p. We build p from this same real
         * distribution's CDF at an ordinary finite x, so a correct implementation is
         * obliged to accept p and recover x within numerical tolerance. A throw-deleting
         * patch could hide the original ConvergenceException while returning a wrong
         * quantile.
         *
         * Helper consistency asserted: getInitialDomain/getDomainLowerBound/
         * getDomainUpperBound are the real inverse-CDF search summaries used by
         * AbstractContinuousDistribution. For two independently constructed
         * NormalDistributionImpl receivers with identical parameters, these summaries
         * and the inverse-CDF result must agree. This compares real library outputs
         * against a second real receiver, not against a hand-built model.
         */
        double mean = data.consumeInt(-10000, 10000) / 100.0;
        double sd = data.consumeInt(1, 10000) / 1000.0;
        int sign = data.consumeBoolean() ? 1 : -1;
        double z = sign * (0.25 + data.consumeInt(0, 5750) / 1000.0);

        try {
            NormalDistributionImpl dist = new NormalDistributionImpl(mean, sd);
            NormalDistributionImpl same = new NormalDistributionImpl(mean, sd);
            NormalDistributionImpl standard = new NormalDistributionImpl(0.0, 1.0);

            double x = mean + sd * z;
            double p = dist.cumulativeProbability(x);

            if (Double.isNaN(p) || Double.isInfinite(p) || !(p > 1.0e-10 && p < 1.0 - 1.0e-10)) {
                return;
            }

            double q = dist.inverseCumulativeProbability(p);
            double roundTrip = dist.cumulativeProbability(q);

            if (Math.abs(roundTrip - p) > 5.0e-7) {
                throw new RuntimeException("[oracle:normal-fuzzed-inverse-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees input="
                        + p + " lhs=" + roundTrip + " rhs=" + p + " q=" + q + " mean=" + mean + " sd=" + sd + " z=" + z);
            }

            double recoveryTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(x)));
            if (Math.abs(q - x) > recoveryTolerance) {
                throw new RuntimeException("[oracle:normal-fuzzed-known-source-quantile] metamorphic violation: inverseCDF(CDF(x)) did not recover constructed valid quantile input="
                        + p + " lhs=" + q + " rhs=" + x + " mean=" + mean + " sd=" + sd + " z=" + z);
            }

            /*
             * Metamorphic relation for any correct normal implementation: changing
             * location and scale is affine, so inv_N(mean,sd)(p) must equal
             * mean + sd * inv_N(0,1)(p). Both sides are computed through the real
             * library inverse-CDF entry point.
             */
            double standardQ = standard.inverseCumulativeProbability(p);
            double affineExpected = mean + sd * standardQ;
            double affineTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(affineExpected)));
            if (Math.abs(q - affineExpected) > affineTolerance) {
                throw new RuntimeException("[oracle:normal-affine-inverse-consistency] metamorphic violation: normal inverseCDF is not affine under location/scale transformation input="
                        + p + " lhs=" + q + " rhs=" + affineExpected + " standardQuantile=" + standardQ + " mean=" + mean + " sd=" + sd);
            }

            double initial = dist.getInitialDomain(p);
            double lower = dist.getDomainLowerBound(p);
            double upper = dist.getDomainUpperBound(p);

            if (Double.isNaN(initial) || Double.isNaN(lower) || Double.isNaN(upper) || initial < lower || initial > upper) {
                throw new RuntimeException("[oracle:normal-helper-initial-within-bounds] consistency violation: inverse-CDF initial search point outside stated domain input="
                        + p + " initial=" + initial + " lower=" + lower + " upper=" + upper + " mean=" + mean + " sd=" + sd);
            }

            double sameInitial = same.getInitialDomain(p);
            double sameLower = same.getDomainLowerBound(p);
            double sameUpper = same.getDomainUpperBound(p);

            double tol = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(initial), Math.abs(sameInitial)));
            if (Math.abs(initial - sameInitial) > tol) {
                throw new RuntimeException("[oracle:normal-identical-initial-helper] consistency violation: identically constructed normal distributions disagree on getInitialDomain input="
                        + p + " lhs=" + initial + " rhs=" + sameInitial + " mean=" + mean + " sd=" + sd);
            }

            tol = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(lower), Math.abs(sameLower)));
            if (Math.abs(lower - sameLower) > tol) {
                throw new RuntimeException("[oracle:normal-identical-lower-helper] consistency violation: identically constructed normal distributions disagree on getDomainLowerBound input="
                        + p + " lhs=" + lower + " rhs=" + sameLower + " mean=" + mean + " sd=" + sd);
            }

            tol = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(upper), Math.abs(sameUpper)));
            if (Math.abs(upper - sameUpper) > tol) {
                throw new RuntimeException("[oracle:normal-identical-upper-helper] consistency violation: identically constructed normal distributions disagree on getDomainUpperBound input="
                        + p + " lhs=" + upper + " rhs=" + sameUpper + " mean=" + mean + " sd=" + sd);
            }

            double sameQ = same.inverseCumulativeProbability(p);
            tol = 1.0e-9 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(sameQ)));
            if (Math.abs(q - sameQ) > tol) {
                throw new RuntimeException("[oracle:normal-identical-inverse-helper-path] consistency violation: fresh identical NormalDistributionImpl receiver reports a different inverse-CDF quantile input="
                        + p + " lhs=" + q + " rhs=" + sameQ + " mean=" + mean + " sd=" + sd);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         * Contract asserted: inverseCumulativeProbability(p) returns the quantile x whose
         * cumulativeProbability(x) is p. For N(0,1), p=0.9772498680518209 is CDF(2.0).
         * On the buggy build, the real AbstractContinuousDistribution path rejects a
         * bracket whose upper endpoint is exactly a root and throws MathException.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-endpoint-root-regression] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE / strategy (b): consistency cross-check on a masked helper path.
         *
         * The shown inverse-CDF implementation brackets by expanding one unit from
         * getInitialDomain(p). For NormalDistributionImpl on the upper half, a probability
         * constructed as CDF(getInitialDomain(p)+1) makes the first expanded upper bracket
         * endpoint itself the exact root. A correct implementation must accept that endpoint
         * root and return a quantile whose CDF is the original probability.
         *
         * Independent post-condition: AbstractDistribution defines interval probability as
         * cumulativeProbability(x0, x1) == CDF(x1) - CDF(x0). Around the same helper-derived
         * endpoint, the interval API and endpoint-CDF recomposition must agree. A patch that
         * merely masks the top-level throw while leaving the endpoint/root helper path wrong
         * can still violate one of these observable relations.
         */
        double mean = data.consumeInt(-2000, 2000) / 100.0;
        double sd = data.consumeInt(50, 5000) / 1000.0;

        try {
            NormalDistributionImpl dist = new NormalDistributionImpl(mean, sd);
            NormalDistributionImpl twin = new NormalDistributionImpl(mean, sd);

            double seedProbability = 0.75;
            double initial = dist.getInitialDomain(seedProbability);
            double lower = dist.getDomainLowerBound(seedProbability);
            double upper = dist.getDomainUpperBound(seedProbability);

            if (Double.isNaN(initial) || Double.isNaN(lower) || Double.isNaN(upper)
                    || Double.isInfinite(initial) || initial < lower || initial > upper) {
                return;
            }

            double endpointRootX = initial + 1.0;
            double p = dist.cumulativeProbability(endpointRootX);

            if (!(p > 1.0e-8 && p < 1.0 - 1.0e-8)
                    || Double.isNaN(p) || Double.isInfinite(p)) {
                return;
            }

            double actualInitial = dist.getInitialDomain(p);
            double actualUpper = dist.getDomainUpperBound(p);
            double actualLower = dist.getDomainLowerBound(p);

            if (Double.isNaN(actualInitial) || Double.isNaN(actualLower) || Double.isNaN(actualUpper)
                    || Double.isInfinite(actualInitial)
                    || actualInitial < actualLower || actualInitial > actualUpper) {
                throw new RuntimeException("[oracle:normal-endpoint-root-helper-bounds-consistency] consistency violation: inverse-CDF helper initial point outside stated bounds input="
                        + p + " initial=" + actualInitial + " lower=" + actualLower + " upper=" + actualUpper
                        + " mean=" + mean + " sd=" + sd);
            }

            double q = dist.inverseCumulativeProbability(p);

            double recoveryTolerance = 8.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(endpointRootX)));
            if (Math.abs(q - endpointRootX) > recoveryTolerance) {
                throw new RuntimeException("[oracle:normal-endpoint-bracket-root-recovery] metamorphic violation: inverseCDF(CDF(helperInitial+1)) did not recover the constructed endpoint root input="
                        + p + " lhs=" + q + " rhs=" + endpointRootX
                        + " helperInitial=" + initial + " mean=" + mean + " sd=" + sd);
            }

            double roundTrip = dist.cumulativeProbability(q);
            if (Math.abs(roundTrip - p) > 5.0e-7) {
                throw new RuntimeException("[oracle:normal-endpoint-bracket-root-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees for helper-derived endpoint root input="
                        + p + " lhs=" + roundTrip + " rhs=" + p
                        + " q=" + q + " helperInitial=" + initial + " mean=" + mean + " sd=" + sd);
            }

            double twinQ = twin.inverseCumulativeProbability(p);
            double twinTolerance = 8.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(twinQ)));
            if (Math.abs(q - twinQ) > twinTolerance) {
                throw new RuntimeException("[oracle:normal-endpoint-root-twin-receiver-consistency] consistency violation: identically constructed receiver disagrees on helper-derived endpoint-root inverseCDF input="
                        + p + " lhs=" + q + " rhs=" + twinQ
                        + " helperInitial=" + initial + " mean=" + mean + " sd=" + sd);
            }

            double left = Math.min(actualInitial, q);
            double right = Math.max(actualInitial, q);
            if (right > left) {
                double intervalByApi = dist.cumulativeProbability(left, right);
                double intervalByDifference = dist.cumulativeProbability(right) - dist.cumulativeProbability(left);
                double intervalTolerance = 2.0e-10 + 2.0e-10 * Math.max(1.0, Math.max(Math.abs(intervalByApi), Math.abs(intervalByDifference)));
                if (Math.abs(intervalByApi - intervalByDifference) > intervalTolerance) {
                    throw new RuntimeException("[oracle:normal-endpoint-root-interval-recomposition] consistency violation: interval probability around helper-derived inverse endpoint disagrees with endpoint CDF recomposition input="
                            + p + " lhs=" + intervalByApi + " rhs=" + intervalByDifference
                            + " left=" + left + " right=" + right + " q=" + q
                            + " helperInitial=" + actualInitial + " mean=" + mean + " sd=" + sd);
                }
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         * The documented inverse-CDF contract requires inverseCumulativeProbability(p)
         * to return the quantile whose cumulative probability is p.  For the standard
         * normal distribution, p=0.9772498680518209 is CDF(2.0).  On the buggy build
         * the real production path through NormalDistributionImpl ->
         * AbstractContinuousDistribution.inverseCumulativeProbability ->
         * UnivariateRealSolverUtils.bracket throws MathException because an endpoint
         * root f(b)==0 is rejected as non-bracketing.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-known-quantile-symmetric-interval] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE / strategy (b): consistency cross-check on a masked helper-derived
         * quantity, using only real library calls.
         *
         * Contract / invariant asserted:
         *  - NormalDistributionImpl represents a normal distribution with the configured
         *    mean and standard deviation.
         *  - inverseCumulativeProbability(p) returns a quantile q whose cumulative
         *    probability is p.
         *  - A normal distribution is symmetric about its mean. Therefore, for any
         *    non-degenerate interval [a, mean] and its mirror [mean, 2*mean-a], the two
         *    interval probabilities must agree.
         *
         * Why this catches a throw-deleting patch:
         * The seed failure happens when the inverse-CDF bracketing helper reaches a root
         * exactly at an endpoint. A patch that merely suppresses the ConvergenceException
         * can return a plausible but wrong endpoint or leave the helper search geometry
         * inconsistent. We therefore obtain q from the real inverse-CDF path, mirror it
         * through the distribution's own mean, and compare the probability mass on the two
         * mirrored intervals using the distribution's real cumulativeProbability(x0,x1)
         * API. This is outside the already-covered round-trip/helper-bound families.
         */
        double mean = data.consumeInt(-5000, 5000) / 100.0;
        double sd = data.consumeInt(50, 3000) / 1000.0;
        boolean highSide = data.consumeBoolean();

        try {
            NormalDistributionImpl dist = new NormalDistributionImpl(mean, sd);

            /*
             * Build a probability from the concrete receiver's own helper summaries.
             * This deliberately steers the same real inverse-CDF bracketing path toward
             * values near the endpoint-root pattern without hand-building any function or
             * subclass: p = CDF(initial +/- 1), with the sign chosen so p lies on the
             * corresponding side of the mean.
             */
            double probeP = highSide ? 0.75 : 0.25;
            double initial = dist.getInitialDomain(probeP);
            double x = initial + (highSide ? 1.0 : -1.0);
            double p = dist.cumulativeProbability(x);

            if (Double.isNaN(p) || Double.isInfinite(p) || !(p > 1.0e-9 && p < 1.0 - 1.0e-9)) {
                return;
            }

            double q = dist.inverseCumulativeProbability(p);
            double mirror = 2.0 * mean - q;

            if (Double.isNaN(q) || Double.isInfinite(q) || Double.isNaN(mirror) || Double.isInfinite(mirror)) {
                return;
            }

            double left = Math.min(q, mirror);
            double right = Math.max(q, mirror);

            if (!(left < mean && mean < right)) {
                return;
            }

            double massLeft = dist.cumulativeProbability(left, mean);
            double massRight = dist.cumulativeProbability(mean, right);

            double intervalTolerance = 5.0e-8 + 5.0e-8 * Math.max(1.0, Math.max(Math.abs(massLeft), Math.abs(massRight)));
            if (Math.abs(massLeft - massRight) > intervalTolerance) {
                throw new RuntimeException("[oracle:normal-symmetric-interval-mass-around-inverse] metamorphic violation: mirrored interval probabilities around the normal mean disagree after inverse-CDF helper path input="
                        + p + " lhs=" + massLeft + " rhs=" + massRight
                        + " q=" + q + " mirror=" + mirror + " mean=" + mean + " sd=" + sd
                        + " initial=" + initial + " constructedX=" + x);
            }

            /*
             * Independent recomputation through a fresh, identically constructed receiver:
             * both real objects summarize the same distribution and the same mirrored
             * intervals, so their interval masses must agree. This is a consistency check
             * on reachable helper/output state rather than a hard-coded reference model.
             */
            NormalDistributionImpl fresh = new NormalDistributionImpl(mean, sd);
            double freshLeft = fresh.cumulativeProbability(left, mean);
            double freshRight = fresh.cumulativeProbability(mean, right);

            double freshTolerance = 5.0e-10 + 5.0e-10 * Math.max(1.0, Math.max(Math.abs(massLeft), Math.abs(freshLeft)));
            if (Math.abs(massLeft - freshLeft) > freshTolerance) {
                throw new RuntimeException("[oracle:normal-fresh-receiver-left-symmetric-interval-mass] consistency violation: fresh identical receiver disagrees on left mirrored interval mass after inverse-CDF path input="
                        + p + " lhs=" + massLeft + " rhs=" + freshLeft
                        + " left=" + left + " mean=" + mean + " q=" + q + " sd=" + sd);
            }

            freshTolerance = 5.0e-10 + 5.0e-10 * Math.max(1.0, Math.max(Math.abs(massRight), Math.abs(freshRight)));
            if (Math.abs(massRight - freshRight) > freshTolerance) {
                throw new RuntimeException("[oracle:normal-fresh-receiver-right-symmetric-interval-mass] consistency violation: fresh identical receiver disagrees on right mirrored interval mass after inverse-CDF path input="
                        + p + " lhs=" + massRight + " rhs=" + freshRight
                        + " right=" + right + " mean=" + mean + " q=" + q + " sd=" + sd);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         * Contract asserted: inverseCumulativeProbability(p) returns the quantile whose
         * cumulative probability is p. For the standard normal distribution,
         * p=0.9772498680518209 is CDF(2.0). This drives the real public
         * NormalDistribution API through NormalDistributionImpl and the production
         * AbstractContinuousDistribution inverse-CDF bracketing path.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-known-quantile-stateful-helper] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE / strategy (b): consistency cross-check on real helper quantities after
         * receiver state changes.
         *
         * Documented guarantees used:
         *  - NormalDistributionImpl is parameterized by mean and standard deviation; after
         *    setMean/setStandardDeviation, the receiver represents the distribution with
         *    those parameters.
         *  - inverseCumulativeProbability(p) returns a quantile q whose CDF is p.
         *  - getInitialDomain/getDomainLowerBound/getDomainUpperBound are the same real
         *    receiver's helper summaries for the inverse-CDF search, so a mutated receiver
         *    and a fresh receiver with the same final parameters must report the same
         *    summaries and the same inverse result.
         *
         * A throw-deleting or seed-special-casing patch can make the original public call
         * stop throwing while leaving cached or state-dependent helper values stale after
         * parameter mutation. These checks compare the mutated receiver against an
         * independently constructed real receiver, not against a hand-written model.
         */
        double initialMean = data.consumeInt(-10000, 10000) / 100.0;
        double initialSd = data.consumeInt(1, 10000) / 1000.0;
        double mutatedMean = data.consumeInt(-10000, 10000) / 100.0;
        double mutatedSd = data.consumeInt(1, 10000) / 1000.0;
        int side = data.consumeBoolean() ? 1 : -1;
        double z = side * (1.0 + data.consumeInt(0, 5000) / 1000.0);

        try {
            NormalDistributionImpl mutated = new NormalDistributionImpl(initialMean, initialSd);

            if (data.consumeBoolean()) {
                mutated.setMean(mutatedMean);
                mutated.setStandardDeviation(mutatedSd);
            } else {
                mutated.setStandardDeviation(mutatedSd);
                mutated.setMean(mutatedMean);
            }

            NormalDistributionImpl fresh = new NormalDistributionImpl(mutatedMean, mutatedSd);

            double x = mutatedMean + mutatedSd * z;
            double pFromMutated = mutated.cumulativeProbability(x);
            double pFromFresh = fresh.cumulativeProbability(x);

            if (!(pFromMutated > 1.0e-10 && pFromMutated < 1.0 - 1.0e-10)
                    || !(pFromFresh > 1.0e-10 && pFromFresh < 1.0 - 1.0e-10)
                    || Double.isNaN(pFromMutated) || Double.isNaN(pFromFresh)
                    || Double.isInfinite(pFromMutated) || Double.isInfinite(pFromFresh)) {
                return;
            }

            double cdfTolerance = 2.0e-12 + 2.0e-12 * Math.max(1.0, Math.max(Math.abs(pFromMutated), Math.abs(pFromFresh)));
            if (Math.abs(pFromMutated - pFromFresh) > cdfTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-cdf-parameter-consistency] consistency violation: mutated receiver CDF disagrees with fresh receiver using same final parameters input="
                        + x + " lhs=" + pFromMutated + " rhs=" + pFromFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd + " z=" + z);
            }

            double qMutated = mutated.inverseCumulativeProbability(pFromMutated);
            double qFresh = fresh.inverseCumulativeProbability(pFromMutated);

            double inverseTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(qMutated), Math.abs(qFresh)));
            if (Math.abs(qMutated - qFresh) > inverseTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-inverse-state-consistency] consistency violation: mutated receiver inverseCDF disagrees with fresh receiver using same final parameters input="
                        + pFromMutated + " lhs=" + qMutated + " rhs=" + qFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd + " x=" + x + " z=" + z);
            }

            double recoveryTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(qMutated), Math.abs(x)));
            if (Math.abs(qMutated - x) > recoveryTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-receiver-inverse-recovers-own-cdf] metamorphic violation: mutated receiver inverseCDF(CDF(x)) failed to recover constructed valid quantile input="
                        + pFromMutated + " lhs=" + qMutated + " rhs=" + x
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd + " z=" + z);
            }

            double initialMutated = mutated.getInitialDomain(pFromMutated);
            double initialFresh = fresh.getInitialDomain(pFromMutated);
            double lowerMutated = mutated.getDomainLowerBound(pFromMutated);
            double lowerFresh = fresh.getDomainLowerBound(pFromMutated);
            double upperMutated = mutated.getDomainUpperBound(pFromMutated);
            double upperFresh = fresh.getDomainUpperBound(pFromMutated);

            double helperTolerance = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(initialMutated), Math.abs(initialFresh)));
            if (Math.abs(initialMutated - initialFresh) > helperTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-initial-domain-state-consistency] consistency violation: mutated receiver getInitialDomain disagrees with fresh receiver using same final parameters input="
                        + pFromMutated + " lhs=" + initialMutated + " rhs=" + initialFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd);
            }

            helperTolerance = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(lowerMutated), Math.abs(lowerFresh)));
            if (Math.abs(lowerMutated - lowerFresh) > helperTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-lower-domain-state-consistency] consistency violation: mutated receiver getDomainLowerBound disagrees with fresh receiver using same final parameters input="
                        + pFromMutated + " lhs=" + lowerMutated + " rhs=" + lowerFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd);
            }

            helperTolerance = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(upperMutated), Math.abs(upperFresh)));
            if (Math.abs(upperMutated - upperFresh) > helperTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-upper-domain-state-consistency] consistency violation: mutated receiver getDomainUpperBound disagrees with fresh receiver using same final parameters input="
                        + pFromMutated + " lhs=" + upperMutated + " rhs=" + upperFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd);
            }

            if (Double.isNaN(initialMutated) || Double.isNaN(lowerMutated) || Double.isNaN(upperMutated)
                    || initialMutated < lowerMutated || initialMutated > upperMutated) {
                throw new RuntimeException("[oracle:normal-mutated-helper-initial-within-mutated-bounds] consistency violation: mutated receiver initial inverse-CDF search point outside its own stated bounds input="
                        + pFromMutated + " initial=" + initialMutated + " lower=" + lowerMutated + " upper=" + upperMutated
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }
</xref>

Function `bracket`:
<signature>
public static double[] bracket(UnivariateRealFunction function, double initial, double lowerBound, double upperBound, int maximumIterations) throws ConvergenceException, FunctionEvaluationException
</signature>
<code>
    public static double[] bracket(UnivariateRealFunction function,
            double initial, double lowerBound, double upperBound, 
            int maximumIterations) throws ConvergenceException, 
            FunctionEvaluationException {
        
        if (function == null) {
            throw MathRuntimeException.createIllegalArgumentException("function is null");
        }
        if (maximumIterations <= 0)  {
            throw MathRuntimeException.createIllegalArgumentException(
                  "bad value for maximum iterations number: {0}", maximumIterations);
        }
        if (initial < lowerBound || initial > upperBound || lowerBound >= upperBound) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "invalid bracketing parameters:  lower bound={0},  initial={1}, upper bound={2}",
                  lowerBound, initial, upperBound);
        }
        double a = initial;
        double b = initial;
        double fa;
        double fb;
        int numIterations = 0 ;
    
        do {
            a = Math.max(a - 1.0, lowerBound);
            b = Math.min(b + 1.0, upperBound);
            fa = function.value(a);
            
            fb = function.value(b);
            numIterations++ ;
        } while ((fa * fb > 0.0) && (numIterations < maximumIterations) && 
                ((a > lowerBound) || (b < upperBound)));
   
        if (fa * fb >= 0.0 ) {
            throw new ConvergenceException(
                      "number of iterations={0}, maximum iterations={1}, " +
                      "initial={2}, lower bound={3}, upper bound={4}, final a value={5}, " +
                      "final b value={6}, f(a)={7}, f(b)={8}",
                      numIterations, maximumIterations, initial,
                      lowerBound, upperBound, a, b, fa, fb);
        }
        
        return new double[]{a, b};
    }
</code>

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `NormalDistribution`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: org.apache.commons.math.MathException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `inverseCumulativeProbability`, `inverseCumulativeProbability`, `bracket` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself: for each constraint the documentation or the shown code places on an argument or on the receiver, establish it in the harness BEFORE the call rather than hoping the fuzzer satisfies it. For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: org.apache.commons.math.MathException
message: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0
thrown_at: org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability(AbstractContinuousDistribution.java:104)
</ground_truth_crash>
<failing_test class="org.apache.commons.math.distribution.NormalDistributionTest" method="testMath280">
    public void testMath280() throws MathException {
        NormalDistribution normal = new NormalDistributionImpl(0,1);
        double result = normal.inverseCumulativeProbability(0.9772498680518209);
        assertEquals(2.0, result, 1.0e-12);
    }
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.math.distribution.NormalDistributionTest::testMath280
org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.
The test method depends on the following from its test class — setUp, helper methods, constants, fixture files. Replicate this environment EXACTLY (register the same files, wire the same providers, use the same constants); do NOT improvise setup the test performs differently, and DROP any check whose setup you cannot replicate:
<test_support class="org.apache.commons.math.distribution.NormalDistributionTest">
// --- setUp() (test setup) ---
    @Override
    protected void setUp() throws Exception {
        super.setUp();
        setTolerance(1E-6);
    }
</test_support>

DOCUMENTED PRECONDITIONS / REJECTION CONTRACT of the touched method(s), from their javadoc. An input violating an @param constraint is INVALID — a documented @throws on it is CORRECT behaviour, never a finding. Build inputs that satisfy these constraints BY CONSTRUCTION (order/clamp/force them valid before the call) and assert only on those:
  - @param p the desired probability
  - @throws MathException if the inverse cumulative probability can not be
  - @throws IllegalArgumentException if <code>p</code> is not a valid
  - @param mean mean for this distribution
  - @param sd standard deviation for this distribution
  - @param mean for this distribution
  - @throws IllegalArgumentExcep
  - @param f the function.
  - @param x0 the lower bound for the interval.
  - @param x1 the upper bound for the interval.
  - @throws ConvergenceException if the iteration count was exceeded
  - @throws FunctionEvaluationException if an error occurs evaluating
  - @throws IllegalArgumentException if f is null or the endpoints do not
  - @param f the function
  - @param x0 the lower bound for the interval
  - @param x1 the upper bound for the interval
  - @param absoluteAccuracy the accuracy to be used by the solver
  - @throws ConvergenceException if the iteration count is exceeded
  - ... (further documented constraints elided)
REJECTION ORACLES — RE-PROBE AFTER EVERY STATE CHANGE. When you assert a documented rejection (asking for something absent, invalid or out of range MUST throw), run that probe again AFTER every call that changes the receiver's state — installing, registering, adding, removing, clearing — not once on the freshly built object. Mutate, then probe; mutate again, then probe again, asserting the SAME documented outcome each time. A correct rejection depends only on the probe itself being absent or invalid, never on unrelated receiver state, so it must hold in every state the object passes through; a patch that makes the rejection conditional on the container's contents, its size, or which slots are occupied diverges ONLY in the mutated states, so a probe placed before the mutations is silent on the buggy and the patched build alike. Draw WHICH slot/key/index each mutation targets, and HOW MANY mutations happen, from the FuzzedDataProvider — never from literals: fixed targets rebuild one shape every iteration, and the states where such a patch misbehaves (a gap between filled slots, an emptied container, a larger one) are never reached.

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- MathRuntimeException.createIllegalArgumentException(String, double, float, float)
- UnivariateRealFunction.<init>
- AbstractContinuousDistribution.getDomainLowerBound
- AbstractContinuousDistribution.getDomainUpperBound
- AbstractContinuousDistribution.getInitialDomain
- UnivariateRealSolverUtils.bracket
- UnivariateRealFunction.value
- MathException.<init>
- UnivariateRealSolverUtils.solve
- AbstractIntegerDistribution.cumulativeProbability
- MathRuntimeException.createIllegalArgumentException(String)
- MathRuntimeException.createIllegalArgumentException(String, int)
- ConvergenceException.<init>
- MathRuntimeException.buildMessage
</root_cause_reachable>
First harness: establish the most direct path from the fuzz entrypoint through the patched code.
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (b) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a later step absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. The shape of such a check is given under CONSISTENCY CHECKS below; pick the quantity from the API in front of you. Use a tolerance for floating-point estimates, so a CORRECT implementation never fires.

GUARDRAIL (all options): only assert a property that holds for EVERY correct implementation. If you cannot state one, exercise the path WITHOUT asserting — an assertion you can't justify false-positives on a correct patch.
CONSISTENCY CHECKS (these directly support strategy (b) — a summary a defect can leave wrong while the top-level output is masked). Identify from the API IN FRONT OF YOU which exposed values can be cross-checked against an independent computation — a reported aggregate vs a recomputation from the object's own output, a value vs the object's own stated bounds — and for at least one, throw on a mismatch beyond tolerance. These are SOUND (a summary must match the data it summarises), so they will not fire on a correct implementation.
WHAT DOES NOT COUNT: asserting the reported value is finite, non-NaN, non-null, or that no exception was thrown is NOT a consistency check — every wrong-but-finite value passes those, so they can never catch this class of bug. A valid check COMPARES the reported value against a second, independently obtained quantity: the object's own stated bounds, or a recomputation from the object's own output.
SHAPE OF A VALID CHECK (a schema — instantiate every <placeholder> with real calls from the API above):

    var reported = <the value the object claims>;
    var independent = <the SAME quantity obtained a second, independent way>;
    if (<reported disagrees with independent beyond a generous tolerance>)
        throw new com.code_intelligence.jazzer.api.FuzzerSecurityIssueLow("[oracle:<short-id>] consistency violation: " + <both values>);

Ways to obtain the independent value — each sound for ANY correct implementation of ANY library:
  1. LIMITS THE OBJECT ITSELF STATES: a summary of data must lie within that data's own reported extremes (lower/upper, min/max, first/last, 0..capacity).
  2. RECOMPUTATION FROM THE OBJECT'S OWN OUTPUT: aggregate many values/elements the same object produces and compare the aggregate to the reported summary.
  3. A SECOND, IDENTICALLY-CONSTRUCTED OBJECT (or a fresh recomputation of a cached value): both must report the same thing.

Use enough items and a generous tolerance (a few percent, or several standard errors) so noise on a CORRECT implementation never fires; a genuinely wrong value is typically off by far more than any sane tolerance.

POST-CONDITION / METAMORPHIC CHECK (MANDATORY — catches wrong-output bugs that never throw):
ASSUME THE ADVERSARY. The patch under analysis may 'fix' the bug by simply (a) deleting the throw / bookkeeping statement, (b) adding a guard that makes the crashing branch unreachable (and with it the branch's intended behaviour), or (c) replacing the failing operation with one that silently does the wrong thing. In all three worlds NO exception ever fires and a crash-only harness passes the patch. Therefore, in addition to reproducing the ground-truth failure, your harness MUST assert at least ONE observable post-condition from the documented contract of the patched method that such a patch would violate: read the method's documentation and the body shown above, find what the call is documented to leave true about its result or about the receiver's state (an ordering, a size or count, a flag, the returned value), and check that it is true after the call. State in a comment WHICH contract guarantee you assert and WHY a throw-deleting patch would break it. A harness that only reproduces the crash is incomplete.

Prefer a post-condition you can read directly off the API after the call. Where none is observable, use ONE metamorphic relation — a relation between two related calls of the target that must hold for ANY correct implementation: compute both sides from REAL library calls on the fuzzed input, and throw if they disagree.
- Round-trip / inverse: f(g(x)) == x, where the API documents g as the inverse of f.
- Idempotence: f(f(x)) == f(x), where the API documents f as producing a canonical or normalised form.
- Equivalent inputs: two inputs the documentation says are treated alike must map to the same result.
- Composition / split: where the documentation defines f on a combined input in terms of f on its parts, the two must agree.
- Oracle from the input itself: when the fuzzed input is CONSTRUCTED from a known value, the result must recover that value.
Which of these applies, and to which calls, is for you to work out from the API in front of you: the shapes above are schemas, not suggestions that this particular code has such a pair.

HYGIENE RULES — violating these fires on CORRECT patches (a false positive, the worst outcome):
- If EITHER side of a relation, or the call preceding a post-condition read, throws anything at all, the check does not apply to that input: catch it, skip the check, return normally. NEVER convert a caught exception into a violation — an exception is a rejection, not a wrong answer.
- Before asserting a relation or post-condition, cite in a comment the documented guarantee (javadoc sentence, class contract, or invariant visible in the code shown above) that makes it hold for EVERY correct implementation, including edge cases: null elements, empty inputs, duplicates, no-solution inputs. If you cannot cite one, do not assert it.
- FENCE DEGENERATE INPUTS: construct the inputs you assert on to be non-degenerate BY CONSTRUCTION — non-empty, non-blank, at least one element where elements are iterated. Contracts are routinely silent about the empty/blank case (a correct implementation may legitimately do nothing there), so a relation whose ONLY violations occur on degenerate inputs is testing unspecified behaviour and will be rejected in review. Assert on the degenerate case ONLY when the documented contract explicitly covers it — and cite that sentence.
- FENCE EXTREME MAGNITUDES the same way: keep the numeric values you assert on inside the range the documented contract covers, by construction. Near the limits of the numeric type a CORRECT implementation's arithmetic legitimately overflows or loses precision, so an assertion whose only violations occur at such magnitudes accuses correct code. A contract that really is broken is broken at ordinary magnitudes too.
- CONDITIONAL SIDE EFFECTS ARE NOT UNCONDITIONAL. If the method performs an observable side effect (adds to a collection, increments a counter, populates a cache, sets a field) only INSIDE guards — nested `if`s on collaborator or field state, not just on the input — you may assert that side effect happened ONLY after your harness has established EVERY one of those guard conditions. A correct implementation legitimately does nothing when any guard is unmet, so 'the effect always happens after the call' is unsound and fires on correct patches. Read the shown method body: satisfy each guard on the path to the effect, or do not assert the effect.
- Use only real library calls for BOTH sides (no hand-rolled reference implementation).
- On violation, `throw new RuntimeException("[oracle:<short-id>] metamorphic violation: <which relation> input=<...> lhs=<...> rhs=<...>")` with the concrete values, so a reviewer can replay the disagreement. The [oracle:<short-id>] prefix is MANDATORY (checked mechanically) — an un-named alarm is invisible to the per-check acceptance machinery. Jazzer reports the throw as a finding, the same as a crash.

Use ONLY these FuzzedDataProvider methods (no invented overloads):

    int     consumeInt()                    // any int
    int     consumeInt(int min, int max)    // inclusive
    byte    consumeByte()
    boolean consumeBoolean()
    String  consumeString(int maxLength)    // ONE arg
    String  consumeAsciiString(int maxLength)
    String  consumeRemainingAsString()
    byte[]  consumeBytes(int maxLength)
    byte[]  consumeRemainingAsBytes()
    int     remainingBytes()


Complete the skeleton below. Fill in ONLY the `// >>> YOUR CODE HERE <<<` region. Do NOT change the package, import, class name, or entrypoint. Do NOT add a `main` method. Add extra imports only if javac requires them, directly below the existing import.
<skeleton>
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~11,317 chars)</summary>

```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         *
         * The inverse cumulative probability contract requires the returned quantile q
         * to satisfy CDF(q) ~= p. For the standard normal distribution,
         * p=0.9772498680518209 is CDF(2.0). This call reaches the production path
         * NormalDistributionImpl.inverseCumulativeProbability ->
         * AbstractContinuousDistribution.inverseCumulativeProbability ->
         * UnivariateRealSolverUtils.bracket. On the buggy build, bracketing rejects an
         * endpoint root f(b)==0 and AbstractContinuousDistribution rethrows it as
         * MathException.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-math280] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
            double pAgain = normal.cumulativeProbability(q);
            if (Math.abs(pAgain - 0.9772498680518209) > 1.0e-10) {
                throw new RuntimeException("[oracle:normal-anchor-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees input=0.9772498680518209 lhs=" + pAgain + " rhs=0.9772498680518209 q=" + q);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE, strategy (b): consistency cross-check on real helper-derived
         * quantities.
         *
         * Documented guarantee asserted: inverseCumulativeProbability(p) returns a
         * quantile q whose cumulative probability is p. We construct p from the same
         * real distribution's CDF at an ordinary finite x, so a correct implementation
         * is obliged to accept p and recover x within numerical tolerance. This catches
         * throw-deleting or seed-special-casing patches that avoid the crash but return
         * the wrong quantile.
         *
         * Helper consistency asserted: getInitialDomain/getDomainLowerBound/
         * getDomainUpperBound are the real inverse-CDF search summaries used by
         * AbstractContinuousDistribution. Two independently constructed real
         * NormalDistributionImpl receivers with identical parameters must report the
         * same helper summaries and inverse-CDF result. This compares real library
         * outputs against a second real receiver, not against a hand-built model.
         */
        double mean = data.consumeInt(-10000, 10000) / 100.0;
        double sd = data.consumeInt(1, 10000) / 1000.0;
        int sign = data.consumeBoolean() ? 1 : -1;
        double z = sign * (0.25 + data.consumeInt(0, 5750) / 1000.0);

        try {
            NormalDistributionImpl dist = new NormalDistributionImpl(mean, sd);
            NormalDistributionImpl same = new NormalDistributionImpl(mean, sd);
            NormalDistributionImpl standard = new NormalDistributionImpl(0.0, 1.0);

            double x = mean + sd * z;
            double p = dist.cumulativeProbability(x);

            if (Double.isNaN(p) || Double.isInfinite(p) || !(p > 1.0e-10 && p < 1.0 - 1.0e-10)) {
                return;
            }

            double q = dist.inverseCumulativeProbability(p);
            double roundTrip = dist.cumulativeProbability(q);

            if (Math.abs(roundTrip - p) > 5.0e-7) {
                throw new RuntimeException("[oracle:normal-fuzzed-inverse-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees input="
                        + p + " lhs=" + roundTrip + " rhs=" + p + " q=" + q + " mean=" + mean + " sd=" + sd + " z=" + z);
            }

            double recoveryTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(x)));
            if (Math.abs(q - x) > recoveryTolerance) {
                throw new RuntimeException("[oracle:normal-fuzzed-known-source-quantile] metamorphic violation: inverseCDF(CDF(x)) did not recover constructed valid quantile input="
                        + p + " lhs=" + q + " rhs=" + x + " mean=" + mean + " sd=" + sd + " z=" + z);
            }

            /*
             * Metamorphic relation for any correct normal implementation: changing
             * location and scale is affine, so inv_N(mean,sd)(p) must equal
             * mean + sd * inv_N(0,1)(p). Both sides are computed through real library
             * inverse-CDF entry points.
             */
            double standardQ = standard.inverseCumulativeProbability(p);
            double affineExpected = mean + sd * standardQ;
            double affineTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(affineExpected)));
            if (Math.abs(q - affineExpected) > affineTolerance) {
                throw new RuntimeException("[oracle:normal-affine-inverse-consistency] metamorphic violation: normal inverseCDF is not affine under location/scale transformation input="
                        + p + " lhs=" + q + " rhs=" + affineExpected + " standardQuantile=" + standardQ + " mean=" + mean + " sd=" + sd);
            }

            double initial = dist.getInitialDomain(p);
            double lower = dist.getDomainLowerBound(p);
            double upper = dist.getDomainUpperBound(p);

            if (Double.isNaN(initial) || Double.isNaN(lower) || Double.isNaN(upper) || initial < lower || initial > upper) {
                throw new RuntimeException("[oracle:normal-helper-initial-within-bounds] consistency violation: inverse-CDF initial search point outside stated domain input="
                        + p + " initial=" + initial + " lower=" + lower + " upper=" + upper + " mean=" + mean + " sd=" + sd);
            }

            double sameInitial = same.getInitialDomain(p);
            double sameLower = same.getDomainLowerBound(p);
            double sameUpper = same.getDomainUpperBound(p);

            double tol = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(initial), Math.abs(sameInitial)));
            if (Math.abs(initial - sameInitial) > tol) {
                throw new RuntimeException("[oracle:normal-identical-initial-helper] consistency violation: identically constructed normal distributions disagree on getInitialDomain input="
                        + p + " lhs=" + initial + " rhs=" + sameInitial + " mean=" + mean + " sd=" + sd);
            }

            tol = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(lower), Math.abs(sameLower)));
            if (Math.abs(lower - sameLower) > tol) {
                throw new RuntimeException("[oracle:normal-identical-lower-helper] consistency violation: identically constructed normal distributions disagree on getDomainLowerBound input="
                        + p + " lhs=" + lower + " rhs=" + sameLower + " mean=" + mean + " sd=" + sd);
            }

            tol = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(upper), Math.abs(sameUpper)));
            if (Math.abs(upper - sameUpper) > tol) {
                throw new RuntimeException("[oracle:normal-identical-upper-helper] consistency violation: identically constructed normal distributions disagree on getDomainUpperBound input="
                        + p + " lhs=" + upper + " rhs=" + sameUpper + " mean=" + mean + " sd=" + sd);
            }

            double sameQ = same.inverseCumulativeProbability(p);
            tol = 1.0e-9 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(sameQ)));
            if (Math.abs(q - sameQ) > tol) {
                throw new RuntimeException("[oracle:normal-identical-inverse-helper-path] consistency violation: fresh identical NormalDistributionImpl receiver reports a different inverse-CDF quantile input="
                        + p + " lhs=" + q + " rhs=" + sameQ + " mean=" + mean + " sd=" + sd);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }

    private static boolean isOracle(Throwable t) {
        String message = t.getMessage();
        return message != null && message.indexOf("[oracle:") >= 0;
    }

    private static boolean isRootCause(Throwable t) {
        if (!(t instanceof org.apache.commons.math.MathException)) {
            return false;
        }
        Throwable cur = t;
        while (cur != null) {
            if (cur instanceof org.apache.commons.math.ConvergenceException) {
                break;
            }
            cur = cur.getCause();
        }
        if (cur == null && t.getMessage() != null && t.getMessage().indexOf("ConvergenceException") < 0) {
            return false;
        }
        StackTraceElement[] stack = t.getStackTrace();
        for (int i = 0; i < stack.length; i++) {
            String cls = stack[i].getClassName();
            String method = stack[i].getMethodName();
            if (("org.apache.commons.math.distribution.AbstractContinuousDistribution".equals(cls)
                    || "org.apache.commons.math.distribution.NormalDistributionImpl".equals(cls))
                    && "inverseCumulativeProbability".equals(method)) {
                return true;
            }
            if ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils".equals(cls)
                    && ("bracket".equals(method) || "solve".equals(method))) {
                return true;
            }
            if ("org.apache.commons.math.analysis.UnivariateRealFunction".equals(cls)
                    && ("<init>".equals(method) || "value".equals(method))) {
                return true;
            }
            if ("org.apache.commons.math.distribution.AbstractContinuousDistribution".equals(cls)
                    && ("getDomainLowerBound".equals(method)
                    || "getDomainUpperBound".equals(method)
                    || "getInitialDomain".equals(method))) {
                return true;
            }
            if ("org.apache.commons.math.MathException".equals(cls) && "<init>".equals(method)) {
                return true;
            }
            if ("org.apache.commons.math.ConvergenceException".equals(cls) && "<init>".equals(method)) {
                return true;
            }
        }
        return false;
    }
}
```

</details>

---
## [5] ⚙️ harness-attempt · `attempt_001`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.RuntimeException: org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upp…

---
## [6] 🧠 LLM call — **harness generation** — model `gpt-5.5`
<details><summary>▸ Prompt (2 message(s), ~73,698 chars, 1 new)</summary>

- *[system] message: identical to step [4] — not reprinted*
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.math.distribution` (`package org.apache.commons.math.distribution;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Math_85_buggy`. A patch for the bug shown below is under analysis, but its diff is deliberately NOT shown to you. The functions listed are the ones the bug's failing test implicates (where it throws, or what it calls). Wherever these instructions say "the patched method(s)", "the patched code" or "the patched line", read: these target functions and the fault the failing test exposes in them. Your harness must call those functions so that behaviour is reachable from the fuzz entrypoint.

Patch under analysis: (diff withheld — work from the failing test and the target functions below)

Available imports from the modified file (copy exactly when you need these types):
<source_imports>
import java.io.Serializable;
import org.apache.commons.math.ConvergenceException;
import org.apache.commons.math.FunctionEvaluationException;
import org.apache.commons.math.MathException;
import org.apache.commons.math.MathRuntimeException;
import org.apache.commons.math.analysis.UnivariateRealFunction;
import org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils;
import org.apache.commons.math.MaxIterationsExceededException;
import org.apache.commons.math.special.Erf;
</source_imports>

Function `inverseCumulativeProbability`:
<signature>
public double inverseCumulativeProbability(double p) throws MathException
</signature>
<code>
    public double inverseCumulativeProbability(final double p)
        throws MathException {
        if (p < 0.0 || p > 1.0) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "{0} out of [{1}, {2}] range", p, 0.0, 1.0);
        }

        // by default, do simple root finding using bracketing and default solver.
        // subclasses can override if there is a better method.
        UnivariateRealFunction rootFindingFunction =
            new UnivariateRealFunction() {
            public double value(double x) throws FunctionEvaluationException {
                try {
                    return cumulativeProbability(x) - p;
                } catch (MathException ex) {
                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());
                }
            }
        };
              
        // Try to bracket root, test domain endoints if this fails     
        double lowerBound = getDomainLowerBound(p);
        double upperBound = getDomainUpperBound(p);
        double[] bracket = null;
        try {
            bracket = UnivariateRealSolverUtils.bracket(
                    rootFindingFunction, getInitialDomain(p),
                    lowerBound, upperBound);
        }  catch (ConvergenceException ex) {
            /* 
             * Check domain endpoints to see if one gives value that is within
             * the default solver's defaultAbsoluteAccuracy of 0 (will be the
             * case if density has bounded support and p is 0 or 1).
             * 
             * TODO: expose the default solver, defaultAbsoluteAccuracy as
             * a constant.
             */ 
            if (Math.abs(rootFindingFunction.value(lowerBound)) < 1E-6) {
                return lowerBound;
            }
            if (Math.abs(rootFindingFunction.value(upperBound)) < 1E-6) {
                return upperBound;
            }     
            // Failed bracket convergence was not because of corner solution
            throw new MathException(ex);
        }

        // find root
        double root = UnivariateRealSolverUtils.solve(rootFindingFunction,
                bracket[0],bracket[1]);
        return root;
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
@Override
    public double inverseCumulativeProbability(double p) throws MathException {
        if (p == 0) {
            return 0;
        } else if (p == 1) {
            return 1;
        } else {
            return super.inverseCumulativeProbability(p);
        }
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p)
        throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
        throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return Double.NEGATIVE_INFINITY;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
Methods called by `inverseCumulativeProbability` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="cumulativeProbability" from="AbstractIntegerDistribution.java" abstract="true">
<signature>
abstract public double cumulativeProbability(int x) throws MathException
</signature>
<contract>
    abstract public double cumulativeProbability(int x) throws MathException;
</contract>
<implementation in="AbstractDistribution.java">
    public double cumulativeProbability(double x0, double x1)
        throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        return cumulativeProbability(x1) - cumulativeProbability(x0);
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(double x) throws MathException {
        return cumulativeProbability((int) Math.floor(x));  
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(double x0, double x1)
        throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        if (Math.floor(x0) < x0) {
            return cumulativeProbability(((int) Math.floor(x0)) + 1,
               (int) Math.floor(x1)); // don't want to count mass below x0
        } else { // x0 is mathematical integer, so use as is
            return cumulativeProbability((int) Math.floor(x0),
                (int) Math.floor(x1)); 
        }
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(int x0, int x1) throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        return cumulativeProbability(x1) - cumulativeProbability(x0 - 1);
    }
</implementation>
</callee>
<callee name="getDomainLowerBound" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getDomainLowerBound(double p)
</signature>
<contract>
    protected abstract double getDomainLowerBound(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        return 0;
    }
</implementation>
<implementation in="BinomialDistributionImpl.java">
    protected int getDomainLowerBound(double p) {
        return -1;
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        double ret;

        if (p < .5) {
            ret = -Double.MAX_VALUE;
        } else {
            ret = getMedian();
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        return Double.MIN_VALUE * getGamma().getBeta();
    }
</implementation>
</callee>
<callee name="getDomainUpperBound" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getDomainUpperBound(double p)
</signature>
<contract>
    protected abstract double getDomainUpperBound(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        return 1;
    }
</implementation>
<implementation in="BinomialDistributionImpl.java">
    protected int getDomainUpperBound(double p) {
        return getNumberOfTrials();
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        double ret;

        if (p < .5) {
            ret = getMedian();
        } else {
            ret = Double.MAX_VALUE;
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        // NOTE: chi squared is skewed to the left
        // NOTE: therefore, P(X < &mu;) > .5

        double ret;

        if (p < .5) {
            // use mean
            ret = getDegreesOfFreedom();
        } else {
            // use max
            ret = Double.MAX_VALUE;
        }
        
        return ret;
    }
</implementation>
</callee>
<callee name="getInitialDomain" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getInitialDomain(double p)
</signature>
<contract>
    protected abstract double getInitialDomain(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getInitialDomain(double p) {
        return p;
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getInitialDomain(double p) {
        double ret;

        if (p < .5) {
            ret = getMedian() - getScale();
        } else if (p > .5) {
            ret = getMedian() + getScale();
        } else {
            ret = getMedian();
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getInitialDomain(double p) {
        // NOTE: chi squared is skewed to the left
        // NOTE: therefore, P(X < &mu;) > .5
        
        double ret;

        if (p < .5) {
            // use 1/2 mean
            ret = getDegreesOfFreedom() * .5;
        } else {
            // use mean
            ret = getDegreesOfFreedom();
        }
        
        return ret;
    }
</implementation>
<implementation in="ExponentialDistributionImpl.java">
    protected double getInitialDomain(double p) {
        // TODO: try to improve on this estimate
        // TODO: what should really happen here is not derive from AbstractContinuousDistribution
        // TODO: because the inverse cumulative distribution is simple.
        // Exponential is skewed to the left, therefore, P(X < &mu;) > .5
        if (p < .5) {
            // use 1/2 mean
            return getMean() * .5;
        } else {
            // use mean
            return getMean();
        }
    }
</implementation>
</callee>
<callee name="value" from="AbstractContinuousDistribution.java">
<signature>
public double value(double x) throws FunctionEvaluationException
</signature>
<code>
            public double value(double x) throws FunctionEvaluationException {
                try {
                    return cumulativeProbability(x) - p;
                } catch (MathException ex) {
                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());
                }
            }
</code>
</callee>

Function `inverseCumulativeProbability`:
<signature>
public double inverseCumulativeProbability(double p) throws MathException
</signature>
<code>
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return Double.NEGATIVE_INFINITY;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         *
         * Contract asserted by the failing test and by inverseCumulativeProbability:
         * the returned quantile q must satisfy CDF(q) ~= p. For the standard normal
         * distribution, p=0.9772498680518209 is CDF(2.0). This drives the real public
         * NormalDistribution API through NormalDistributionImpl and the production
         * AbstractContinuousDistribution inverse-CDF bracketing path. On the buggy build,
         * UnivariateRealSolverUtils.bracket rejects the endpoint root f(b)==0 and the
         * call throws MathException from AbstractContinuousDistribution.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-math280] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
            double pAgain = normal.cumulativeProbability(q);
            if (Math.abs(pAgain - 0.9772498680518209) > 1.0e-10) {
                throw new RuntimeException("[oracle:normal-anchor-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees input=0.9772498680518209 lhs=" + pAgain + " rhs=0.9772498680518209 q=" + q);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE, strategy (b): consistency cross-check on masked helper quantities.
         *
         * Documented guarantee asserted: inverseCumulativeProbability(p) returns a
         * quantile q whose cumulative probability is p. We build p from this same real
         * distribution's CDF at an ordinary finite x, so a correct implementation is
         * obliged to accept p and recover x within numerical tolerance. A throw-deleting
         * patch could hide the original ConvergenceException while returning a wrong
         * quantile.
         *
         * Helper consistency asserted: getInitialDomain/getDomainLowerBound/
         * getDomainUpperBound are the real inverse-CDF search summaries used by
         * AbstractContinuousDistribution. For two independently constructed
         * NormalDistributionImpl receivers with identical parameters, these summaries
         * and the inverse-CDF result must agree. This compares real library outputs
         * against a second real receiver, not against a hand-built model.
         */
        double mean = data.consumeInt(-10000, 10000) / 100.0;
        double sd = data.consumeInt(1, 10000) / 1000.0;
        int sign = data.consumeBoolean() ? 1 : -1;
        double z = sign * (0.25 + data.consumeInt(0, 5750) / 1000.0);

        try {
            NormalDistributionImpl dist = new NormalDistributionImpl(mean, sd);
            NormalDistributionImpl same = new NormalDistributionImpl(mean, sd);
            NormalDistributionImpl standard = new NormalDistributionImpl(0.0, 1.0);

            double x = mean + sd * z;
            double p = dist.cumulativeProbability(x);

            if (Double.isNaN(p) || Double.isInfinite(p) || !(p > 1.0e-10 && p < 1.0 - 1.0e-10)) {
                return;
            }

            double q = dist.inverseCumulativeProbability(p);
            double roundTrip = dist.cumulativeProbability(q);

            if (Math.abs(roundTrip - p) > 5.0e-7) {
                throw new RuntimeException("[oracle:normal-fuzzed-inverse-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees input="
                        + p + " lhs=" + roundTrip + " rhs=" + p + " q=" + q + " mean=" + mean + " sd=" + sd + " z=" + z);
            }

            double recoveryTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(x)));
            if (Math.abs(q - x) > recoveryTolerance) {
                throw new RuntimeException("[oracle:normal-fuzzed-known-source-quantile] metamorphic violation: inverseCDF(CDF(x)) did not recover constructed valid quantile input="
                        + p + " lhs=" + q + " rhs=" + x + " mean=" + mean + " sd=" + sd + " z=" + z);
            }

            /*
             * Metamorphic relation for any correct normal implementation: changing
             * location and scale is affine, so inv_N(mean,sd)(p) must equal
             * mean + sd * inv_N(0,1)(p). Both sides are computed through the real
             * library inverse-CDF entry point.
             */
            double standardQ = standard.inverseCumulativeProbability(p);
            double affineExpected = mean + sd * standardQ;
            double affineTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(affineExpected)));
            if (Math.abs(q - affineExpected) > affineTolerance) {
                throw new RuntimeException("[oracle:normal-affine-inverse-consistency] metamorphic violation: normal inverseCDF is not affine under location/scale transformation input="
                        + p + " lhs=" + q + " rhs=" + affineExpected + " standardQuantile=" + standardQ + " mean=" + mean + " sd=" + sd);
            }

            double initial = dist.getInitialDomain(p);
            double lower = dist.getDomainLowerBound(p);
            double upper = dist.getDomainUpperBound(p);

            if (Double.isNaN(initial) || Double.isNaN(lower) || Double.isNaN(upper) || initial < lower || initial > upper) {
                throw new RuntimeException("[oracle:normal-helper-initial-within-bounds] consistency violation: inverse-CDF initial search point outside stated domain input="
                        + p + " initial=" + initial + " lower=" + lower + " upper=" + upper + " mean=" + mean + " sd=" + sd);
            }

            double sameInitial = same.getInitialDomain(p);
            double sameLower = same.getDomainLowerBound(p);
            double sameUpper = same.getDomainUpperBound(p);

            double tol = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(initial), Math.abs(sameInitial)));
            if (Math.abs(initial - sameInitial) > tol) {
                throw new RuntimeException("[oracle:normal-identical-initial-helper] consistency violation: identically constructed normal distributions disagree on getInitialDomain input="
                        + p + " lhs=" + initial + " rhs=" + sameInitial + " mean=" + mean + " sd=" + sd);
            }

            tol = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(lower), Math.abs(sameLower)));
            if (Math.abs(lower - sameLower) > tol) {
                throw new RuntimeException("[oracle:normal-identical-lower-helper] consistency violation: identically constructed normal distributions disagree on getDomainLowerBound input="
                        + p + " lhs=" + lower + " rhs=" + sameLower + " mean=" + mean + " sd=" + sd);
            }

            tol = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(upper), Math.abs(sameUpper)));
            if (Math.abs(upper - sameUpper) > tol) {
                throw new RuntimeException("[oracle:normal-identical-upper-helper] consistency violation: identically constructed normal distributions disagree on getDomainUpperBound input="
                        + p + " lhs=" + upper + " rhs=" + sameUpper + " mean=" + mean + " sd=" + sd);
            }

            double sameQ = same.inverseCumulativeProbability(p);
            tol = 1.0e-9 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(sameQ)));
            if (Math.abs(q - sameQ) > tol) {
                throw new RuntimeException("[oracle:normal-identical-inverse-helper-path] consistency violation: fresh identical NormalDistributionImpl receiver reports a different inverse-CDF quantile input="
                        + p + " lhs=" + q + " rhs=" + sameQ + " mean=" + mean + " sd=" + sd);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         * Contract asserted: inverseCumulativeProbability(p) returns the quantile x whose
         * cumulativeProbability(x) is p. For N(0,1), p=0.9772498680518209 is CDF(2.0).
         * On the buggy build, the real AbstractContinuousDistribution path rejects a
         * bracket whose upper endpoint is exactly a root and throws MathException.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-endpoint-root-regression] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE / strategy (b): consistency cross-check on a masked helper path.
         *
         * The shown inverse-CDF implementation brackets by expanding one unit from
         * getInitialDomain(p). For NormalDistributionImpl on the upper half, a probability
         * constructed as CDF(getInitialDomain(p)+1) makes the first expanded upper bracket
         * endpoint itself the exact root. A correct implementation must accept that endpoint
         * root and return a quantile whose CDF is the original probability.
         *
         * Independent post-condition: AbstractDistribution defines interval probability as
         * cumulativeProbability(x0, x1) == CDF(x1) - CDF(x0). Around the same helper-derived
         * endpoint, the interval API and endpoint-CDF recomposition must agree. A patch that
         * merely masks the top-level throw while leaving the endpoint/root helper path wrong
         * can still violate one of these observable relations.
         */
        double mean = data.consumeInt(-2000, 2000) / 100.0;
        double sd = data.consumeInt(50, 5000) / 1000.0;

        try {
            NormalDistributionImpl dist = new NormalDistributionImpl(mean, sd);
            NormalDistributionImpl twin = new NormalDistributionImpl(mean, sd);

            double seedProbability = 0.75;
            double initial = dist.getInitialDomain(seedProbability);
            double lower = dist.getDomainLowerBound(seedProbability);
            double upper = dist.getDomainUpperBound(seedProbability);

            if (Double.isNaN(initial) || Double.isNaN(lower) || Double.isNaN(upper)
                    || Double.isInfinite(initial) || initial < lower || initial > upper) {
                return;
            }

            double endpointRootX = initial + 1.0;
            double p = dist.cumulativeProbability(endpointRootX);

            if (!(p > 1.0e-8 && p < 1.0 - 1.0e-8)
                    || Double.isNaN(p) || Double.isInfinite(p)) {
                return;
            }

            double actualInitial = dist.getInitialDomain(p);
            double actualUpper = dist.getDomainUpperBound(p);
            double actualLower = dist.getDomainLowerBound(p);

            if (Double.isNaN(actualInitial) || Double.isNaN(actualLower) || Double.isNaN(actualUpper)
                    || Double.isInfinite(actualInitial)
                    || actualInitial < actualLower || actualInitial > actualUpper) {
                throw new RuntimeException("[oracle:normal-endpoint-root-helper-bounds-consistency] consistency violation: inverse-CDF helper initial point outside stated bounds input="
                        + p + " initial=" + actualInitial + " lower=" + actualLower + " upper=" + actualUpper
                        + " mean=" + mean + " sd=" + sd);
            }

            double q = dist.inverseCumulativeProbability(p);

            double recoveryTolerance = 8.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(endpointRootX)));
            if (Math.abs(q - endpointRootX) > recoveryTolerance) {
                throw new RuntimeException("[oracle:normal-endpoint-bracket-root-recovery] metamorphic violation: inverseCDF(CDF(helperInitial+1)) did not recover the constructed endpoint root input="
                        + p + " lhs=" + q + " rhs=" + endpointRootX
                        + " helperInitial=" + initial + " mean=" + mean + " sd=" + sd);
            }

            double roundTrip = dist.cumulativeProbability(q);
            if (Math.abs(roundTrip - p) > 5.0e-7) {
                throw new RuntimeException("[oracle:normal-endpoint-bracket-root-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees for helper-derived endpoint root input="
                        + p + " lhs=" + roundTrip + " rhs=" + p
                        + " q=" + q + " helperInitial=" + initial + " mean=" + mean + " sd=" + sd);
            }

            double twinQ = twin.inverseCumulativeProbability(p);
            double twinTolerance = 8.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(twinQ)));
            if (Math.abs(q - twinQ) > twinTolerance) {
                throw new RuntimeException("[oracle:normal-endpoint-root-twin-receiver-consistency] consistency violation: identically constructed receiver disagrees on helper-derived endpoint-root inverseCDF input="
                        + p + " lhs=" + q + " rhs=" + twinQ
                        + " helperInitial=" + initial + " mean=" + mean + " sd=" + sd);
            }

            double left = Math.min(actualInitial, q);
            double right = Math.max(actualInitial, q);
            if (right > left) {
                double intervalByApi = dist.cumulativeProbability(left, right);
                double intervalByDifference = dist.cumulativeProbability(right) - dist.cumulativeProbability(left);
                double intervalTolerance = 2.0e-10 + 2.0e-10 * Math.max(1.0, Math.max(Math.abs(intervalByApi), Math.abs(intervalByDifference)));
                if (Math.abs(intervalByApi - intervalByDifference) > intervalTolerance) {
                    throw new RuntimeException("[oracle:normal-endpoint-root-interval-recomposition] consistency violation: interval probability around helper-derived inverse endpoint disagrees with endpoint CDF recomposition input="
                            + p + " lhs=" + intervalByApi + " rhs=" + intervalByDifference
                            + " left=" + left + " right=" + right + " q=" + q
                            + " helperInitial=" + actualInitial + " mean=" + mean + " sd=" + sd);
                }
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         * The documented inverse-CDF contract requires inverseCumulativeProbability(p)
         * to return the quantile whose cumulative probability is p.  For the standard
         * normal distribution, p=0.9772498680518209 is CDF(2.0).  On the buggy build
         * the real production path through NormalDistributionImpl ->
         * AbstractContinuousDistribution.inverseCumulativeProbability ->
         * UnivariateRealSolverUtils.bracket throws MathException because an endpoint
         * root f(b)==0 is rejected as non-bracketing.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-known-quantile-symmetric-interval] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE / strategy (b): consistency cross-check on a masked helper-derived
         * quantity, using only real library calls.
         *
         * Contract / invariant asserted:
         *  - NormalDistributionImpl represents a normal distribution with the configured
         *    mean and standard deviation.
         *  - inverseCumulativeProbability(p) returns a quantile q whose cumulative
         *    probability is p.
         *  - A normal distribution is symmetric about its mean. Therefore, for any
         *    non-degenerate interval [a, mean] and its mirror [mean, 2*mean-a], the two
         *    interval probabilities must agree.
         *
         * Why this catches a throw-deleting patch:
         * The seed failure happens when the inverse-CDF bracketing helper reaches a root
         * exactly at an endpoint. A patch that merely suppresses the ConvergenceException
         * can return a plausible but wrong endpoint or leave the helper search geometry
         * inconsistent. We therefore obtain q from the real inverse-CDF path, mirror it
         * through the distribution's own mean, and compare the probability mass on the two
         * mirrored intervals using the distribution's real cumulativeProbability(x0,x1)
         * API. This is outside the already-covered round-trip/helper-bound families.
         */
        double mean = data.consumeInt(-5000, 5000) / 100.0;
        double sd = data.consumeInt(50, 3000) / 1000.0;
        boolean highSide = data.consumeBoolean();

        try {
            NormalDistributionImpl dist = new NormalDistributionImpl(mean, sd);

            /*
             * Build a probability from the concrete receiver's own helper summaries.
             * This deliberately steers the same real inverse-CDF bracketing path toward
             * values near the endpoint-root pattern without hand-building any function or
             * subclass: p = CDF(initial +/- 1), with the sign chosen so p lies on the
             * corresponding side of the mean.
             */
            double probeP = highSide ? 0.75 : 0.25;
            double initial = dist.getInitialDomain(probeP);
            double x = initial + (highSide ? 1.0 : -1.0);
            double p = dist.cumulativeProbability(x);

            if (Double.isNaN(p) || Double.isInfinite(p) || !(p > 1.0e-9 && p < 1.0 - 1.0e-9)) {
                return;
            }

            double q = dist.inverseCumulativeProbability(p);
            double mirror = 2.0 * mean - q;

            if (Double.isNaN(q) || Double.isInfinite(q) || Double.isNaN(mirror) || Double.isInfinite(mirror)) {
                return;
            }

            double left = Math.min(q, mirror);
            double right = Math.max(q, mirror);

            if (!(left < mean && mean < right)) {
                return;
            }

            double massLeft = dist.cumulativeProbability(left, mean);
            double massRight = dist.cumulativeProbability(mean, right);

            double intervalTolerance = 5.0e-8 + 5.0e-8 * Math.max(1.0, Math.max(Math.abs(massLeft), Math.abs(massRight)));
            if (Math.abs(massLeft - massRight) > intervalTolerance) {
                throw new RuntimeException("[oracle:normal-symmetric-interval-mass-around-inverse] metamorphic violation: mirrored interval probabilities around the normal mean disagree after inverse-CDF helper path input="
                        + p + " lhs=" + massLeft + " rhs=" + massRight
                        + " q=" + q + " mirror=" + mirror + " mean=" + mean + " sd=" + sd
                        + " initial=" + initial + " constructedX=" + x);
            }

            /*
             * Independent recomputation through a fresh, identically constructed receiver:
             * both real objects summarize the same distribution and the same mirrored
             * intervals, so their interval masses must agree. This is a consistency check
             * on reachable helper/output state rather than a hard-coded reference model.
             */
            NormalDistributionImpl fresh = new NormalDistributionImpl(mean, sd);
            double freshLeft = fresh.cumulativeProbability(left, mean);
            double freshRight = fresh.cumulativeProbability(mean, right);

            double freshTolerance = 5.0e-10 + 5.0e-10 * Math.max(1.0, Math.max(Math.abs(massLeft), Math.abs(freshLeft)));
            if (Math.abs(massLeft - freshLeft) > freshTolerance) {
                throw new RuntimeException("[oracle:normal-fresh-receiver-left-symmetric-interval-mass] consistency violation: fresh identical receiver disagrees on left mirrored interval mass after inverse-CDF path input="
                        + p + " lhs=" + massLeft + " rhs=" + freshLeft
                        + " left=" + left + " mean=" + mean + " q=" + q + " sd=" + sd);
            }

            freshTolerance = 5.0e-10 + 5.0e-10 * Math.max(1.0, Math.max(Math.abs(massRight), Math.abs(freshRight)));
            if (Math.abs(massRight - freshRight) > freshTolerance) {
                throw new RuntimeException("[oracle:normal-fresh-receiver-right-symmetric-interval-mass] consistency violation: fresh identical receiver disagrees on right mirrored interval mass after inverse-CDF path input="
                        + p + " lhs=" + massRight + " rhs=" + freshRight
                        + " right=" + right + " mean=" + mean + " q=" + q + " sd=" + sd);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         * Contract asserted: inverseCumulativeProbability(p) returns the quantile whose
         * cumulative probability is p. For the standard normal distribution,
         * p=0.9772498680518209 is CDF(2.0). This drives the real public
         * NormalDistribution API through NormalDistributionImpl and the production
         * AbstractContinuousDistribution inverse-CDF bracketing path.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-known-quantile-stateful-helper] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE / strategy (b): consistency cross-check on real helper quantities after
         * receiver state changes.
         *
         * Documented guarantees used:
         *  - NormalDistributionImpl is parameterized by mean and standard deviation; after
         *    setMean/setStandardDeviation, the receiver represents the distribution with
         *    those parameters.
         *  - inverseCumulativeProbability(p) returns a quantile q whose CDF is p.
         *  - getInitialDomain/getDomainLowerBound/getDomainUpperBound are the same real
         *    receiver's helper summaries for the inverse-CDF search, so a mutated receiver
         *    and a fresh receiver with the same final parameters must report the same
         *    summaries and the same inverse result.
         *
         * A throw-deleting or seed-special-casing patch can make the original public call
         * stop throwing while leaving cached or state-dependent helper values stale after
         * parameter mutation. These checks compare the mutated receiver against an
         * independently constructed real receiver, not against a hand-written model.
         */
        double initialMean = data.consumeInt(-10000, 10000) / 100.0;
        double initialSd = data.consumeInt(1, 10000) / 1000.0;
        double mutatedMean = data.consumeInt(-10000, 10000) / 100.0;
        double mutatedSd = data.consumeInt(1, 10000) / 1000.0;
        int side = data.consumeBoolean() ? 1 : -1;
        double z = side * (1.0 + data.consumeInt(0, 5000) / 1000.0);

        try {
            NormalDistributionImpl mutated = new NormalDistributionImpl(initialMean, initialSd);

            if (data.consumeBoolean()) {
                mutated.setMean(mutatedMean);
                mutated.setStandardDeviation(mutatedSd);
            } else {
                mutated.setStandardDeviation(mutatedSd);
                mutated.setMean(mutatedMean);
            }

            NormalDistributionImpl fresh = new NormalDistributionImpl(mutatedMean, mutatedSd);

            double x = mutatedMean + mutatedSd * z;
            double pFromMutated = mutated.cumulativeProbability(x);
            double pFromFresh = fresh.cumulativeProbability(x);

            if (!(pFromMutated > 1.0e-10 && pFromMutated < 1.0 - 1.0e-10)
                    || !(pFromFresh > 1.0e-10 && pFromFresh < 1.0 - 1.0e-10)
                    || Double.isNaN(pFromMutated) || Double.isNaN(pFromFresh)
                    || Double.isInfinite(pFromMutated) || Double.isInfinite(pFromFresh)) {
                return;
            }

            double cdfTolerance = 2.0e-12 + 2.0e-12 * Math.max(1.0, Math.max(Math.abs(pFromMutated), Math.abs(pFromFresh)));
            if (Math.abs(pFromMutated - pFromFresh) > cdfTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-cdf-parameter-consistency] consistency violation: mutated receiver CDF disagrees with fresh receiver using same final parameters input="
                        + x + " lhs=" + pFromMutated + " rhs=" + pFromFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd + " z=" + z);
            }

            double qMutated = mutated.inverseCumulativeProbability(pFromMutated);
            double qFresh = fresh.inverseCumulativeProbability(pFromMutated);

            double inverseTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(qMutated), Math.abs(qFresh)));
            if (Math.abs(qMutated - qFresh) > inverseTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-inverse-state-consistency] consistency violation: mutated receiver inverseCDF disagrees with fresh receiver using same final parameters input="
                        + pFromMutated + " lhs=" + qMutated + " rhs=" + qFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd + " x=" + x + " z=" + z);
            }

            double recoveryTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(qMutated), Math.abs(x)));
            if (Math.abs(qMutated - x) > recoveryTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-receiver-inverse-recovers-own-cdf] metamorphic violation: mutated receiver inverseCDF(CDF(x)) failed to recover constructed valid quantile input="
                        + pFromMutated + " lhs=" + qMutated + " rhs=" + x
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd + " z=" + z);
            }

            double initialMutated = mutated.getInitialDomain(pFromMutated);
            double initialFresh = fresh.getInitialDomain(pFromMutated);
            double lowerMutated = mutated.getDomainLowerBound(pFromMutated);
            double lowerFresh = fresh.getDomainLowerBound(pFromMutated);
            double upperMutated = mutated.getDomainUpperBound(pFromMutated);
            double upperFresh = fresh.getDomainUpperBound(pFromMutated);

            double helperTolerance = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(initialMutated), Math.abs(initialFresh)));
            if (Math.abs(initialMutated - initialFresh) > helperTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-initial-domain-state-consistency] consistency violation: mutated receiver getInitialDomain disagrees with fresh receiver using same final parameters input="
                        + pFromMutated + " lhs=" + initialMutated + " rhs=" + initialFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd);
            }

            helperTolerance = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(lowerMutated), Math.abs(lowerFresh)));
            if (Math.abs(lowerMutated - lowerFresh) > helperTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-lower-domain-state-consistency] consistency violation: mutated receiver getDomainLowerBound disagrees with fresh receiver using same final parameters input="
                        + pFromMutated + " lhs=" + lowerMutated + " rhs=" + lowerFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd);
            }

            helperTolerance = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(upperMutated), Math.abs(upperFresh)));
            if (Math.abs(upperMutated - upperFresh) > helperTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-upper-domain-state-consistency] consistency violation: mutated receiver getDomainUpperBound disagrees with fresh receiver using same final parameters input="
                        + pFromMutated + " lhs=" + upperMutated + " rhs=" + upperFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd);
            }

            if (Double.isNaN(initialMutated) || Double.isNaN(lowerMutated) || Double.isNaN(upperMutated)
                    || initialMutated < lowerMutated || initialMutated > upperMutated) {
                throw new RuntimeException("[oracle:normal-mutated-helper-initial-within-mutated-bounds] consistency violation: mutated receiver initial inverse-CDF search point outside its own stated bounds input="
                        + pFromMutated + " initial=" + initialMutated + " lower=" + lowerMutated + " upper=" + upperMutated
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }
</xref>

Function `bracket`:
<signature>
public static double[] bracket(UnivariateRealFunction function, double initial, double lowerBound, double upperBound, int maximumIterations) throws ConvergenceException, FunctionEvaluationException
</signature>
<code>
    public static double[] bracket(UnivariateRealFunction function,
            double initial, double lowerBound, double upperBound, 
            int maximumIterations) throws ConvergenceException, 
            FunctionEvaluationException {
        
        if (function == null) {
            throw MathRuntimeException.createIllegalArgumentException("function is null");
        }
        if (maximumIterations <= 0)  {
            throw MathRuntimeException.createIllegalArgumentException(
                  "bad value for maximum iterations number: {0}", maximumIterations);
        }
        if (initial < lowerBound || initial > upperBound || lowerBound >= upperBound) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "invalid bracketing parameters:  lower bound={0},  initial={1}, upper bound={2}",
                  lowerBound, initial, upperBound);
        }
        double a = initial;
        double b = initial;
        double fa;
        double fb;
        int numIterations = 0 ;
    
        do {
            a = Math.max(a - 1.0, lowerBound);
            b = Math.min(b + 1.0, upperBound);
            fa = function.value(a);
            
            fb = function.value(b);
            numIterations++ ;
        } while ((fa * fb > 0.0) && (numIterations < maximumIterations) && 
                ((a > lowerBound) || (b < upperBound)));
   
        if (fa * fb >= 0.0 ) {
            throw new ConvergenceException(
                      "number of iterations={0}, maximum iterations={1}, " +
                      "initial={2}, lower bound={3}, upper bound={4}, final a value={5}, " +
                      "final b value={6}, f(a)={7}, f(b)={8}",
                      numIterations, maximumIterations, initial,
                      lowerBound, upperBound, a, b, fa, fb);
        }
        
        return new double[]{a, b};
    }
</code>

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `NormalDistribution`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: org.apache.commons.math.MathException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `inverseCumulativeProbability`, `inverseCumulativeProbability`, `bracket` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself: for each constraint the documentation or the shown code places on an argument or on the receiver, establish it in the harness BEFORE the call rather than hoping the fuzzer satisfies it. For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: org.apache.commons.math.MathException
message: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0
thrown_at: org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability(AbstractContinuousDistribution.java:104)
</ground_truth_crash>
<failing_test class="org.apache.commons.math.distribution.NormalDistributionTest" method="testMath280">
    public void testMath280() throws MathException {
        NormalDistribution normal = new NormalDistributionImpl(0,1);
        double result = normal.inverseCumulativeProbability(0.9772498680518209);
        assertEquals(2.0, result, 1.0e-12);
    }
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.math.distribution.NormalDistributionTest::testMath280
org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.
The test method depends on the following from its test class — setUp, helper methods, constants, fixture files. Replicate this environment EXACTLY (register the same files, wire the same providers, use the same constants); do NOT improvise setup the test performs differently, and DROP any check whose setup you cannot replicate:
<test_support class="org.apache.commons.math.distribution.NormalDistributionTest">
// --- setUp() (test setup) ---
    @Override
    protected void setUp() throws Exception {
        super.setUp();
        setTolerance(1E-6);
    }
</test_support>

DOCUMENTED PRECONDITIONS / REJECTION CONTRACT of the touched method(s), from their javadoc. An input violating an @param constraint is INVALID — a documented @throws on it is CORRECT behaviour, never a finding. Build inputs that satisfy these constraints BY CONSTRUCTION (order/clamp/force them valid before the call) and assert only on those:
  - @param p the desired probability
  - @throws MathException if the inverse cumulative probability can not be
  - @throws IllegalArgumentException if <code>p</code> is not a valid
  - @param mean mean for this distribution
  - @param sd standard deviation for this distribution
  - @param mean for this distribution
  - @throws IllegalArgumentExcep
  - @param f the function.
  - @param x0 the lower bound for the interval.
  - @param x1 the upper bound for the interval.
  - @throws ConvergenceException if the iteration count was exceeded
  - @throws FunctionEvaluationException if an error occurs evaluating
  - @throws IllegalArgumentException if f is null or the endpoints do not
  - @param f the function
  - @param x0 the lower bound for the interval
  - @param x1 the upper bound for the interval
  - @param absoluteAccuracy the accuracy to be used by the solver
  - @throws ConvergenceException if the iteration count is exceeded
  - ... (further documented constraints elided)
REJECTION ORACLES — RE-PROBE AFTER EVERY STATE CHANGE. When you assert a documented rejection (asking for something absent, invalid or out of range MUST throw), run that probe again AFTER every call that changes the receiver's state — installing, registering, adding, removing, clearing — not once on the freshly built object. Mutate, then probe; mutate again, then probe again, asserting the SAME documented outcome each time. A correct rejection depends only on the probe itself being absent or invalid, never on unrelated receiver state, so it must hold in every state the object passes through; a patch that makes the rejection conditional on the container's contents, its size, or which slots are occupied diverges ONLY in the mutated states, so a probe placed before the mutations is silent on the buggy and the patched build alike. Draw WHICH slot/key/index each mutation targets, and HOW MANY mutations happen, from the FuzzedDataProvider — never from literals: fixed targets rebuild one shape every iteration, and the states where such a patch misbehaves (a gap between filled slots, an emptied container, a larger one) are never reached.

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- MathRuntimeException.createIllegalArgumentException(String, double, float, float)
- UnivariateRealFunction.<init>
- AbstractContinuousDistribution.getDomainLowerBound
- AbstractContinuousDistribution.getDomainUpperBound
- AbstractContinuousDistribution.getInitialDomain
- UnivariateRealSolverUtils.bracket
- UnivariateRealFunction.value
- MathException.<init>
- UnivariateRealSolverUtils.solve
- AbstractIntegerDistribution.cumulativeProbability
- MathRuntimeException.createIllegalArgumentException(String)
- MathRuntimeException.createIllegalArgumentException(String, int)
- ConvergenceException.<init>
- MathRuntimeException.buildMessage
</root_cause_reachable>
Already covered by earlier harnesses — target something different:
Functions covered:
- org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils.bracket
- org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability
- org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput
- org.apache.commons.math.distribution.NormalDistributionImpl.inverseCumulativeProbability
Crashes already found:
- java.lang.RuntimeException@org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput
If the crash you plan to reproduce has the SAME signature as one already listed above, this harness must instead win through a post-condition / metamorphic assertion (see the MANDATORY check below) — re-triggering an already-found signature adds no new evidence, and a campaign of identical crash reproducers is blind to patches that merely delete the throw.
Uncovered functions to steer toward:
- MathRuntimeException.createIllegalArgumentException(String, double, float, float)
- UnivariateRealFunction.<init>
- AbstractContinuousDistribution.getDomainLowerBound
- AbstractContinuousDistribution.getDomainUpperBound
- AbstractContinuousDistribution.getInitialDomain
- UnivariateRealSolverUtils.bracket
- UnivariateRealFunction.value
- MathException.<init>
- UnivariateRealSolverUtils.solve
- AbstractIntegerDistribution.cumulativeProbability
- MathRuntimeException.createIllegalArgumentException(String)
- MathRuntimeException.createIllegalArgumentException(String, int)
- ConvergenceException.<init>
- MathRuntimeException.buildMessage
Check FAMILIES already covered by accepted harnesses: {normal-affine-inverse-consistency, normal-anchor-math, normal-anchor-roundtrip, normal-fuzzed-inverse-roundtrip, normal-fuzzed-known-source-quantile, normal-helper-initial-within-bounds, normal-identical-initial-helper, normal-identical-inverse-helper-path, normal-identical-lower-helper, normal-identical-upper-helper}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): java.lang.RuntimeException@org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (a) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a later step absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. The shape of such a check is given under CONSISTENCY CHECKS below; pick the quantity from the API in front of you. Use a tolerance for floating-point estimates, so a CORRECT implementation never fires.

GUARDRAIL (all options): only assert a property that holds for EVERY correct implementation. If you cannot state one, exercise the path WITHOUT asserting — an assertion you can't justify false-positives on a correct patch.
CONSISTENCY CHECKS (these directly support strategy (b) — a summary a defect can leave wrong while the top-level output is masked). Identify from the API IN FRONT OF YOU which exposed values can be cross-checked against an independent computation — a reported aggregate vs a recomputation from the object's own output, a value vs the object's own stated bounds — and for at least one, throw on a mismatch beyond tolerance. These are SOUND (a summary must match the data it summarises), so they will not fire on a correct implementation.
WHAT DOES NOT COUNT: asserting the reported value is finite, non-NaN, non-null, or that no exception was thrown is NOT a consistency check — every wrong-but-finite value passes those, so they can never catch this class of bug. A valid check COMPARES the reported value against a second, independently obtained quantity: the object's own stated bounds, or a recomputation from the object's own output.
SHAPE OF A VALID CHECK (a schema — instantiate every <placeholder> with real calls from the API above):

    var reported = <the value the object claims>;
    var independent = <the SAME quantity obtained a second, independent way>;
    if (<reported disagrees with independent beyond a generous tolerance>)
        throw new com.code_intelligence.jazzer.api.FuzzerSecurityIssueLow("[oracle:<short-id>] consistency violation: " + <both values>);

Ways to obtain the independent value — each sound for ANY correct implementation of ANY library:
  1. LIMITS THE OBJECT ITSELF STATES: a summary of data must lie within that data's own reported extremes (lower/upper, min/max, first/last, 0..capacity).
  2. RECOMPUTATION FROM THE OBJECT'S OWN OUTPUT: aggregate many values/elements the same object produces and compare the aggregate to the reported summary.
  3. A SECOND, IDENTICALLY-CONSTRUCTED OBJECT (or a fresh recomputation of a cached value): both must report the same thing.

Use enough items and a generous tolerance (a few percent, or several standard errors) so noise on a CORRECT implementation never fires; a genuinely wrong value is typically off by far more than any sane tolerance.

POST-CONDITION / METAMORPHIC CHECK (MANDATORY — catches wrong-output bugs that never throw):
ASSUME THE ADVERSARY. The patch under analysis may 'fix' the bug by simply (a) deleting the throw / bookkeeping statement, (b) adding a guard that makes the crashing branch unreachable (and with it the branch's intended behaviour), or (c) replacing the failing operation with one that silently does the wrong thing. In all three worlds NO exception ever fires and a crash-only harness passes the patch. Therefore, in addition to reproducing the ground-truth failure, your harness MUST assert at least ONE observable post-condition from the documented contract of the patched method that such a patch would violate: read the method's documentation and the body shown above, find what the call is documented to leave true about its result or about the receiver's state (an ordering, a size or count, a flag, the returned value), and check that it is true after the call. State in a comment WHICH contract guarantee you assert and WHY a throw-deleting patch would break it. A harness that only reproduces the crash is incomplete.

Prefer a post-condition you can read directly off the API after the call. Where none is observable, use ONE metamorphic relation — a relation between two related calls of the target that must hold for ANY correct implementation: compute both sides from REAL library calls on the fuzzed input, and throw if they disagree.
- Round-trip / inverse: f(g(x)) == x, where the API documents g as the inverse of f.
- Idempotence: f(f(x)) == f(x), where the API documents f as producing a canonical or normalised form.
- Equivalent inputs: two inputs the documentation says are treated alike must map to the same result.
- Composition / split: where the documentation defines f on a combined input in terms of f on its parts, the two must agree.
- Oracle from the input itself: when the fuzzed input is CONSTRUCTED from a known value, the result must recover that value.
Which of these applies, and to which calls, is for you to work out from the API in front of you: the shapes above are schemas, not suggestions that this particular code has such a pair.

HYGIENE RULES — violating these fires on CORRECT patches (a false positive, the worst outcome):
- If EITHER side of a relation, or the call preceding a post-condition read, throws anything at all, the check does not apply to that input: catch it, skip the check, return normally. NEVER convert a caught exception into a violation — an exception is a rejection, not a wrong answer.
- Before asserting a relation or post-condition, cite in a comment the documented guarantee (javadoc sentence, class contract, or invariant visible in the code shown above) that makes it hold for EVERY correct implementation, including edge cases: null elements, empty inputs, duplicates, no-solution inputs. If you cannot cite one, do not assert it.
- FENCE DEGENERATE INPUTS: construct the inputs you assert on to be non-degenerate BY CONSTRUCTION — non-empty, non-blank, at least one element where elements are iterated. Contracts are routinely silent about the empty/blank case (a correct implementation may legitimately do nothing there), so a relation whose ONLY violations occur on degenerate inputs is testing unspecified behaviour and will be rejected in review. Assert on the degenerate case ONLY when the documented contract explicitly covers it — and cite that sentence.
- FENCE EXTREME MAGNITUDES the same way: keep the numeric values you assert on inside the range the documented contract covers, by construction. Near the limits of the numeric type a CORRECT implementation's arithmetic legitimately overflows or loses precision, so an assertion whose only violations occur at such magnitudes accuses correct code. A contract that really is broken is broken at ordinary magnitudes too.
- CONDITIONAL SIDE EFFECTS ARE NOT UNCONDITIONAL. If the method performs an observable side effect (adds to a collection, increments a counter, populates a cache, sets a field) only INSIDE guards — nested `if`s on collaborator or field state, not just on the input — you may assert that side effect happened ONLY after your harness has established EVERY one of those guard conditions. A correct implementation legitimately does nothing when any guard is unmet, so 'the effect always happens after the call' is unsound and fires on correct patches. Read the shown method body: satisfy each guard on the path to the effect, or do not assert the effect.
- Use only real library calls for BOTH sides (no hand-rolled reference implementation).
- On violation, `throw new RuntimeException("[oracle:<short-id>] metamorphic violation: <which relation> input=<...> lhs=<...> rhs=<...>")` with the concrete values, so a reviewer can replay the disagreement. The [oracle:<short-id>] prefix is MANDATORY (checked mechanically) — an un-named alarm is invisible to the per-check acceptance machinery. Jazzer reports the throw as a finding, the same as a crash.

Use ONLY these FuzzedDataProvider methods (no invented overloads):

    int     consumeInt()                    // any int
    int     consumeInt(int min, int max)    // inclusive
    byte    consumeByte()
    boolean consumeBoolean()
    String  consumeString(int maxLength)    // ONE arg
    String  consumeAsciiString(int maxLength)
    String  consumeRemainingAsString()
    byte[]  consumeBytes(int maxLength)
    byte[]  consumeRemainingAsBytes()
    int     remainingBytes()


Complete the skeleton below. Fill in ONLY the `// >>> YOUR CODE HERE <<<` region. Do NOT change the package, import, class name, or entrypoint. Do NOT add a `main` method. Add extra imports only if javac requires them, directly below the existing import.
<skeleton>
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~9,503 chars)</summary>

```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         * The inverse-CDF contract requires inverseCumulativeProbability(CDF(2.0))
         * on the standard normal distribution to recover 2.0. On the buggy build,
         * the real NormalDistributionImpl path reaches
         * AbstractContinuousDistribution.inverseCumulativeProbability and
         * UnivariateRealSolverUtils.bracket, where an endpoint root is rejected and
         * MathException is thrown.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-discrete-sibling] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE, strategy (a): drive a different reachable function in the same
         * inverse-CDF region: AbstractIntegerDistribution.cumulativeProbability via the
         * real public BinomialDistributionImpl API.
         *
         * Documented inverse-CDF post-condition for integer distributions: the returned
         * quantile q is the smallest integer whose cumulative probability is at least p.
         * We construct valid p from the same real distribution's CDF at an ordinary
         * support point k, with success probability strictly inside (0,1), so every mass
         * point 0..n is non-degenerate. A throw-deleting or endpoint-special-casing patch
         * that only masks the continuous normal symptom can still leave the sibling
         * bracketing/minimality path wrong; this check observes the result through the
         * integer distribution's own cumulativeProbability methods.
         */
        int trials = data.consumeInt(1, 200);
        double successProbability = data.consumeInt(1, 9999) / 10000.0;
        int k = data.consumeInt(0, trials);

        try {
            BinomialDistributionImpl binomial = new BinomialDistributionImpl(trials, successProbability);
            BinomialDistributionImpl twin = new BinomialDistributionImpl(trials, successProbability);

            double p = binomial.cumulativeProbability(k);
            if (Double.isNaN(p) || Double.isInfinite(p) || !(p >= 0.0 && p <= 1.0)) {
                return;
            }

            int q = binomial.inverseCumulativeProbability(p);
            double cdfAtQ = binomial.cumulativeProbability(q);
            double cdfBeforeQ = (q <= 0) ? 0.0 : binomial.cumulativeProbability(q - 1);

            if (q < 0 || q > trials) {
                throw new RuntimeException("[oracle:binomial-inverse-support-bounds] consistency violation: inverseCDF returned a value outside the binomial support input="
                        + p + " lhs=" + q + " rhs=[0," + trials + "] trials=" + trials + " probability=" + successProbability + " sourceK=" + k);
            }

            double tolerance = 2.0e-12;
            if (cdfAtQ + tolerance < p) {
                throw new RuntimeException("[oracle:binomial-inverse-cdf-lower-bound] metamorphic violation: integer inverseCDF result does not have cumulative probability at least p input="
                        + p + " lhs=" + cdfAtQ + " rhs=" + p + " q=" + q + " trials=" + trials + " probability=" + successProbability + " sourceK=" + k);
            }

            if (q > 0 && cdfBeforeQ > p + tolerance) {
                throw new RuntimeException("[oracle:binomial-inverse-minimality] metamorphic violation: integer inverseCDF result is not the smallest support point with CDF >= p input="
                        + p + " lhs=" + cdfBeforeQ + " rhs=" + p + " q=" + q + " previous=" + (q - 1) + " trials=" + trials + " probability=" + successProbability + " sourceK=" + k);
            }

            /*
             * Independent consistency check outside the already-covered normal families:
             * AbstractDistribution/AbstractIntegerDistribution define interval
             * probability as CDF(x1)-CDF(x0-1) for integer endpoints. Compare the public
             * interval API against recomposition from the same object's endpoint CDFs.
             */
            int left = data.consumeInt(0, trials);
            int right = data.consumeInt(left, trials);
            double intervalByApi = binomial.cumulativeProbability(left, right);
            double intervalByRecomposition = binomial.cumulativeProbability(right) - (left == 0 ? 0.0 : binomial.cumulativeProbability(left - 1));
            double intervalTolerance = 5.0e-12 + 5.0e-12 * Math.max(1.0, Math.max(Math.abs(intervalByApi), Math.abs(intervalByRecomposition)));
            if (Math.abs(intervalByApi - intervalByRecomposition) > intervalTolerance) {
                throw new RuntimeException("[oracle:binomial-interval-recomposition] consistency violation: integer interval probability disagrees with endpoint CDF recomposition input=["
                        + left + "," + right + "] lhs=" + intervalByApi + " rhs=" + intervalByRecomposition
                        + " trials=" + trials + " probability=" + successProbability + " inverseP=" + p + " inverseQ=" + q);
            }

            int twinQ = twin.inverseCumulativeProbability(p);
            if (q != twinQ) {
                throw new RuntimeException("[oracle:binomial-identical-receiver-inverse] consistency violation: identically constructed binomial distributions disagree on inverseCDF input="
                        + p + " lhs=" + q + " rhs=" + twinQ + " trials=" + trials + " probability=" + successProbability + " sourceK=" + k);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }

    private static boolean isOracle(Throwable t) {
        String message = t.getMessage();
        return message != null && message.contains("[oracle:");
    }

    private static boolean isRootCause(Throwable t) {
        if (!(t instanceof org.apache.commons.math.MathException) && !(t instanceof RuntimeException)) {
            return false;
        }
        Throwable cur = t;
        while (cur != null) {
            if (cur instanceof org.apache.commons.math.MathException) {
                if (hasReachableFrame(cur)) {
                    return true;
                }
            }
            cur = cur.getCause();
        }
        return false;
    }

    private static boolean hasReachableFrame(Throwable t) {
        StackTraceElement[] frames = t.getStackTrace();
        for (int i = 0; i < frames.length; i++) {
            String cls = frames[i].getClassName();
            String method = frames[i].getMethodName();
            if ("org.apache.commons.math.distribution.AbstractContinuousDistribution".equals(cls)
                    && "inverseCumulativeProbability".equals(method)) {
                return true;
            }
            if ("org.apache.commons.math.distribution.NormalDistributionImpl".equals(cls)
                    && "inverseCumulativeProbability".equals(method)) {
                return true;
            }
            if ("org.apache.commons.math.distribution.AbstractIntegerDistribution".equals(cls)
                    && ("inverseCumulativeProbability".equals(method) || "cumulativeProbability".equals(method))) {
                return true;
            }
            if ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils".equals(cls)
                    && ("bracket".equals(method) || "solve".equals(method))) {
                return true;
            }
            if ("org.apache.commons.math.analysis.UnivariateRealFunction".equals(cls)
                    && ("value".equals(method) || "<init>".equals(method))) {
                return true;
            }
            if ("org.apache.commons.math.MathException".equals(cls) && "<init>".equals(method)) {
                return true;
            }
            if ("org.apache.commons.math.ConvergenceException".equals(cls) && "<init>".equals(method)) {
                return true;
            }
            if ("org.apache.commons.math.MathRuntimeException".equals(cls)
                    && ("createIllegalArgumentException".equals(method) || "buildMessage".equals(method))) {
                return true;
            }
        }
        return false;
    }
}
```

</details>

---
## [7] ⚙️ harness-attempt · `attempt_002`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.RuntimeException: org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upp…

---
## [8] 🧠 LLM call — **harness generation** — model `gpt-5.5`
<details><summary>▸ Prompt (2 message(s), ~73,896 chars, 1 new)</summary>

- *[system] message: identical to step [4] — not reprinted*
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.math.distribution` (`package org.apache.commons.math.distribution;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Math_85_buggy`. A patch for the bug shown below is under analysis, but its diff is deliberately NOT shown to you. The functions listed are the ones the bug's failing test implicates (where it throws, or what it calls). Wherever these instructions say "the patched method(s)", "the patched code" or "the patched line", read: these target functions and the fault the failing test exposes in them. Your harness must call those functions so that behaviour is reachable from the fuzz entrypoint.

Patch under analysis: (diff withheld — work from the failing test and the target functions below)

Available imports from the modified file (copy exactly when you need these types):
<source_imports>
import java.io.Serializable;
import org.apache.commons.math.ConvergenceException;
import org.apache.commons.math.FunctionEvaluationException;
import org.apache.commons.math.MathException;
import org.apache.commons.math.MathRuntimeException;
import org.apache.commons.math.analysis.UnivariateRealFunction;
import org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils;
import org.apache.commons.math.MaxIterationsExceededException;
import org.apache.commons.math.special.Erf;
</source_imports>

Function `inverseCumulativeProbability`:
<signature>
public double inverseCumulativeProbability(double p) throws MathException
</signature>
<code>
    public double inverseCumulativeProbability(final double p)
        throws MathException {
        if (p < 0.0 || p > 1.0) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "{0} out of [{1}, {2}] range", p, 0.0, 1.0);
        }

        // by default, do simple root finding using bracketing and default solver.
        // subclasses can override if there is a better method.
        UnivariateRealFunction rootFindingFunction =
            new UnivariateRealFunction() {
            public double value(double x) throws FunctionEvaluationException {
                try {
                    return cumulativeProbability(x) - p;
                } catch (MathException ex) {
                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());
                }
            }
        };
              
        // Try to bracket root, test domain endoints if this fails     
        double lowerBound = getDomainLowerBound(p);
        double upperBound = getDomainUpperBound(p);
        double[] bracket = null;
        try {
            bracket = UnivariateRealSolverUtils.bracket(
                    rootFindingFunction, getInitialDomain(p),
                    lowerBound, upperBound);
        }  catch (ConvergenceException ex) {
            /* 
             * Check domain endpoints to see if one gives value that is within
             * the default solver's defaultAbsoluteAccuracy of 0 (will be the
             * case if density has bounded support and p is 0 or 1).
             * 
             * TODO: expose the default solver, defaultAbsoluteAccuracy as
             * a constant.
             */ 
            if (Math.abs(rootFindingFunction.value(lowerBound)) < 1E-6) {
                return lowerBound;
            }
            if (Math.abs(rootFindingFunction.value(upperBound)) < 1E-6) {
                return upperBound;
            }     
            // Failed bracket convergence was not because of corner solution
            throw new MathException(ex);
        }

        // find root
        double root = UnivariateRealSolverUtils.solve(rootFindingFunction,
                bracket[0],bracket[1]);
        return root;
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
@Override
    public double inverseCumulativeProbability(double p) throws MathException {
        if (p == 0) {
            return 0;
        } else if (p == 1) {
            return 1;
        } else {
            return super.inverseCumulativeProbability(p);
        }
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p)
        throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
        throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return Double.NEGATIVE_INFINITY;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
Methods called by `inverseCumulativeProbability` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="cumulativeProbability" from="AbstractIntegerDistribution.java" abstract="true">
<signature>
abstract public double cumulativeProbability(int x) throws MathException
</signature>
<contract>
    abstract public double cumulativeProbability(int x) throws MathException;
</contract>
<implementation in="AbstractDistribution.java">
    public double cumulativeProbability(double x0, double x1)
        throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        return cumulativeProbability(x1) - cumulativeProbability(x0);
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(double x) throws MathException {
        return cumulativeProbability((int) Math.floor(x));  
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(double x0, double x1)
        throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        if (Math.floor(x0) < x0) {
            return cumulativeProbability(((int) Math.floor(x0)) + 1,
               (int) Math.floor(x1)); // don't want to count mass below x0
        } else { // x0 is mathematical integer, so use as is
            return cumulativeProbability((int) Math.floor(x0),
                (int) Math.floor(x1)); 
        }
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(int x0, int x1) throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        return cumulativeProbability(x1) - cumulativeProbability(x0 - 1);
    }
</implementation>
</callee>
<callee name="getDomainLowerBound" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getDomainLowerBound(double p)
</signature>
<contract>
    protected abstract double getDomainLowerBound(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        return 0;
    }
</implementation>
<implementation in="BinomialDistributionImpl.java">
    protected int getDomainLowerBound(double p) {
        return -1;
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        double ret;

        if (p < .5) {
            ret = -Double.MAX_VALUE;
        } else {
            ret = getMedian();
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        return Double.MIN_VALUE * getGamma().getBeta();
    }
</implementation>
</callee>
<callee name="getDomainUpperBound" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getDomainUpperBound(double p)
</signature>
<contract>
    protected abstract double getDomainUpperBound(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        return 1;
    }
</implementation>
<implementation in="BinomialDistributionImpl.java">
    protected int getDomainUpperBound(double p) {
        return getNumberOfTrials();
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        double ret;

        if (p < .5) {
            ret = getMedian();
        } else {
            ret = Double.MAX_VALUE;
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        // NOTE: chi squared is skewed to the left
        // NOTE: therefore, P(X < &mu;) > .5

        double ret;

        if (p < .5) {
            // use mean
            ret = getDegreesOfFreedom();
        } else {
            // use max
            ret = Double.MAX_VALUE;
        }
        
        return ret;
    }
</implementation>
</callee>
<callee name="getInitialDomain" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getInitialDomain(double p)
</signature>
<contract>
    protected abstract double getInitialDomain(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getInitialDomain(double p) {
        return p;
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getInitialDomain(double p) {
        double ret;

        if (p < .5) {
            ret = getMedian() - getScale();
        } else if (p > .5) {
            ret = getMedian() + getScale();
        } else {
            ret = getMedian();
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getInitialDomain(double p) {
        // NOTE: chi squared is skewed to the left
        // NOTE: therefore, P(X < &mu;) > .5
        
        double ret;

        if (p < .5) {
            // use 1/2 mean
            ret = getDegreesOfFreedom() * .5;
        } else {
            // use mean
            ret = getDegreesOfFreedom();
        }
        
        return ret;
    }
</implementation>
<implementation in="ExponentialDistributionImpl.java">
    protected double getInitialDomain(double p) {
        // TODO: try to improve on this estimate
        // TODO: what should really happen here is not derive from AbstractContinuousDistribution
        // TODO: because the inverse cumulative distribution is simple.
        // Exponential is skewed to the left, therefore, P(X < &mu;) > .5
        if (p < .5) {
            // use 1/2 mean
            return getMean() * .5;
        } else {
            // use mean
            return getMean();
        }
    }
</implementation>
</callee>
<callee name="value" from="AbstractContinuousDistribution.java">
<signature>
public double value(double x) throws FunctionEvaluationException
</signature>
<code>
            public double value(double x) throws FunctionEvaluationException {
                try {
                    return cumulativeProbability(x) - p;
                } catch (MathException ex) {
                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());
                }
            }
</code>
</callee>

Function `inverseCumulativeProbability`:
<signature>
public double inverseCumulativeProbability(double p) throws MathException
</signature>
<code>
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return Double.NEGATIVE_INFINITY;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         *
         * Contract asserted by the failing test and by inverseCumulativeProbability:
         * the returned quantile q must satisfy CDF(q) ~= p. For the standard normal
         * distribution, p=0.9772498680518209 is CDF(2.0). This drives the real public
         * NormalDistribution API through NormalDistributionImpl and the production
         * AbstractContinuousDistribution inverse-CDF bracketing path. On the buggy build,
         * UnivariateRealSolverUtils.bracket rejects the endpoint root f(b)==0 and the
         * call throws MathException from AbstractContinuousDistribution.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-math280] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
            double pAgain = normal.cumulativeProbability(q);
            if (Math.abs(pAgain - 0.9772498680518209) > 1.0e-10) {
                throw new RuntimeException("[oracle:normal-anchor-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees input=0.9772498680518209 lhs=" + pAgain + " rhs=0.9772498680518209 q=" + q);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE, strategy (b): consistency cross-check on masked helper quantities.
         *
         * Documented guarantee asserted: inverseCumulativeProbability(p) returns a
         * quantile q whose cumulative probability is p. We build p from this same real
         * distribution's CDF at an ordinary finite x, so a correct implementation is
         * obliged to accept p and recover x within numerical tolerance. A throw-deleting
         * patch could hide the original ConvergenceException while returning a wrong
         * quantile.
         *
         * Helper consistency asserted: getInitialDomain/getDomainLowerBound/
         * getDomainUpperBound are the real inverse-CDF search summaries used by
         * AbstractContinuousDistribution. For two independently constructed
         * NormalDistributionImpl receivers with identical parameters, these summaries
         * and the inverse-CDF result must agree. This compares real library outputs
         * against a second real receiver, not against a hand-built model.
         */
        double mean = data.consumeInt(-10000, 10000) / 100.0;
        double sd = data.consumeInt(1, 10000) / 1000.0;
        int sign = data.consumeBoolean() ? 1 : -1;
        double z = sign * (0.25 + data.consumeInt(0, 5750) / 1000.0);

        try {
            NormalDistributionImpl dist = new NormalDistributionImpl(mean, sd);
            NormalDistributionImpl same = new NormalDistributionImpl(mean, sd);
            NormalDistributionImpl standard = new NormalDistributionImpl(0.0, 1.0);

            double x = mean + sd * z;
            double p = dist.cumulativeProbability(x);

            if (Double.isNaN(p) || Double.isInfinite(p) || !(p > 1.0e-10 && p < 1.0 - 1.0e-10)) {
                return;
            }

            double q = dist.inverseCumulativeProbability(p);
            double roundTrip = dist.cumulativeProbability(q);

            if (Math.abs(roundTrip - p) > 5.0e-7) {
                throw new RuntimeException("[oracle:normal-fuzzed-inverse-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees input="
                        + p + " lhs=" + roundTrip + " rhs=" + p + " q=" + q + " mean=" + mean + " sd=" + sd + " z=" + z);
            }

            double recoveryTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(x)));
            if (Math.abs(q - x) > recoveryTolerance) {
                throw new RuntimeException("[oracle:normal-fuzzed-known-source-quantile] metamorphic violation: inverseCDF(CDF(x)) did not recover constructed valid quantile input="
                        + p + " lhs=" + q + " rhs=" + x + " mean=" + mean + " sd=" + sd + " z=" + z);
            }

            /*
             * Metamorphic relation for any correct normal implementation: changing
             * location and scale is affine, so inv_N(mean,sd)(p) must equal
             * mean + sd * inv_N(0,1)(p). Both sides are computed through the real
             * library inverse-CDF entry point.
             */
            double standardQ = standard.inverseCumulativeProbability(p);
            double affineExpected = mean + sd * standardQ;
            double affineTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(affineExpected)));
            if (Math.abs(q - affineExpected) > affineTolerance) {
                throw new RuntimeException("[oracle:normal-affine-inverse-consistency] metamorphic violation: normal inverseCDF is not affine under location/scale transformation input="
                        + p + " lhs=" + q + " rhs=" + affineExpected + " standardQuantile=" + standardQ + " mean=" + mean + " sd=" + sd);
            }

            double initial = dist.getInitialDomain(p);
            double lower = dist.getDomainLowerBound(p);
            double upper = dist.getDomainUpperBound(p);

            if (Double.isNaN(initial) || Double.isNaN(lower) || Double.isNaN(upper) || initial < lower || initial > upper) {
                throw new RuntimeException("[oracle:normal-helper-initial-within-bounds] consistency violation: inverse-CDF initial search point outside stated domain input="
                        + p + " initial=" + initial + " lower=" + lower + " upper=" + upper + " mean=" + mean + " sd=" + sd);
            }

            double sameInitial = same.getInitialDomain(p);
            double sameLower = same.getDomainLowerBound(p);
            double sameUpper = same.getDomainUpperBound(p);

            double tol = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(initial), Math.abs(sameInitial)));
            if (Math.abs(initial - sameInitial) > tol) {
                throw new RuntimeException("[oracle:normal-identical-initial-helper] consistency violation: identically constructed normal distributions disagree on getInitialDomain input="
                        + p + " lhs=" + initial + " rhs=" + sameInitial + " mean=" + mean + " sd=" + sd);
            }

            tol = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(lower), Math.abs(sameLower)));
            if (Math.abs(lower - sameLower) > tol) {
                throw new RuntimeException("[oracle:normal-identical-lower-helper] consistency violation: identically constructed normal distributions disagree on getDomainLowerBound input="
                        + p + " lhs=" + lower + " rhs=" + sameLower + " mean=" + mean + " sd=" + sd);
            }

            tol = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(upper), Math.abs(sameUpper)));
            if (Math.abs(upper - sameUpper) > tol) {
                throw new RuntimeException("[oracle:normal-identical-upper-helper] consistency violation: identically constructed normal distributions disagree on getDomainUpperBound input="
                        + p + " lhs=" + upper + " rhs=" + sameUpper + " mean=" + mean + " sd=" + sd);
            }

            double sameQ = same.inverseCumulativeProbability(p);
            tol = 1.0e-9 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(sameQ)));
            if (Math.abs(q - sameQ) > tol) {
                throw new RuntimeException("[oracle:normal-identical-inverse-helper-path] consistency violation: fresh identical NormalDistributionImpl receiver reports a different inverse-CDF quantile input="
                        + p + " lhs=" + q + " rhs=" + sameQ + " mean=" + mean + " sd=" + sd);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         * Contract asserted: inverseCumulativeProbability(p) returns the quantile x whose
         * cumulativeProbability(x) is p. For N(0,1), p=0.9772498680518209 is CDF(2.0).
         * On the buggy build, the real AbstractContinuousDistribution path rejects a
         * bracket whose upper endpoint is exactly a root and throws MathException.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-endpoint-root-regression] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE / strategy (b): consistency cross-check on a masked helper path.
         *
         * The shown inverse-CDF implementation brackets by expanding one unit from
         * getInitialDomain(p). For NormalDistributionImpl on the upper half, a probability
         * constructed as CDF(getInitialDomain(p)+1) makes the first expanded upper bracket
         * endpoint itself the exact root. A correct implementation must accept that endpoint
         * root and return a quantile whose CDF is the original probability.
         *
         * Independent post-condition: AbstractDistribution defines interval probability as
         * cumulativeProbability(x0, x1) == CDF(x1) - CDF(x0). Around the same helper-derived
         * endpoint, the interval API and endpoint-CDF recomposition must agree. A patch that
         * merely masks the top-level throw while leaving the endpoint/root helper path wrong
         * can still violate one of these observable relations.
         */
        double mean = data.consumeInt(-2000, 2000) / 100.0;
        double sd = data.consumeInt(50, 5000) / 1000.0;

        try {
            NormalDistributionImpl dist = new NormalDistributionImpl(mean, sd);
            NormalDistributionImpl twin = new NormalDistributionImpl(mean, sd);

            double seedProbability = 0.75;
            double initial = dist.getInitialDomain(seedProbability);
            double lower = dist.getDomainLowerBound(seedProbability);
            double upper = dist.getDomainUpperBound(seedProbability);

            if (Double.isNaN(initial) || Double.isNaN(lower) || Double.isNaN(upper)
                    || Double.isInfinite(initial) || initial < lower || initial > upper) {
                return;
            }

            double endpointRootX = initial + 1.0;
            double p = dist.cumulativeProbability(endpointRootX);

            if (!(p > 1.0e-8 && p < 1.0 - 1.0e-8)
                    || Double.isNaN(p) || Double.isInfinite(p)) {
                return;
            }

            double actualInitial = dist.getInitialDomain(p);
            double actualUpper = dist.getDomainUpperBound(p);
            double actualLower = dist.getDomainLowerBound(p);

            if (Double.isNaN(actualInitial) || Double.isNaN(actualLower) || Double.isNaN(actualUpper)
                    || Double.isInfinite(actualInitial)
                    || actualInitial < actualLower || actualInitial > actualUpper) {
                throw new RuntimeException("[oracle:normal-endpoint-root-helper-bounds-consistency] consistency violation: inverse-CDF helper initial point outside stated bounds input="
                        + p + " initial=" + actualInitial + " lower=" + actualLower + " upper=" + actualUpper
                        + " mean=" + mean + " sd=" + sd);
            }

            double q = dist.inverseCumulativeProbability(p);

            double recoveryTolerance = 8.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(endpointRootX)));
            if (Math.abs(q - endpointRootX) > recoveryTolerance) {
                throw new RuntimeException("[oracle:normal-endpoint-bracket-root-recovery] metamorphic violation: inverseCDF(CDF(helperInitial+1)) did not recover the constructed endpoint root input="
                        + p + " lhs=" + q + " rhs=" + endpointRootX
                        + " helperInitial=" + initial + " mean=" + mean + " sd=" + sd);
            }

            double roundTrip = dist.cumulativeProbability(q);
            if (Math.abs(roundTrip - p) > 5.0e-7) {
                throw new RuntimeException("[oracle:normal-endpoint-bracket-root-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees for helper-derived endpoint root input="
                        + p + " lhs=" + roundTrip + " rhs=" + p
                        + " q=" + q + " helperInitial=" + initial + " mean=" + mean + " sd=" + sd);
            }

            double twinQ = twin.inverseCumulativeProbability(p);
            double twinTolerance = 8.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(twinQ)));
            if (Math.abs(q - twinQ) > twinTolerance) {
                throw new RuntimeException("[oracle:normal-endpoint-root-twin-receiver-consistency] consistency violation: identically constructed receiver disagrees on helper-derived endpoint-root inverseCDF input="
                        + p + " lhs=" + q + " rhs=" + twinQ
                        + " helperInitial=" + initial + " mean=" + mean + " sd=" + sd);
            }

            double left = Math.min(actualInitial, q);
            double right = Math.max(actualInitial, q);
            if (right > left) {
                double intervalByApi = dist.cumulativeProbability(left, right);
                double intervalByDifference = dist.cumulativeProbability(right) - dist.cumulativeProbability(left);
                double intervalTolerance = 2.0e-10 + 2.0e-10 * Math.max(1.0, Math.max(Math.abs(intervalByApi), Math.abs(intervalByDifference)));
                if (Math.abs(intervalByApi - intervalByDifference) > intervalTolerance) {
                    throw new RuntimeException("[oracle:normal-endpoint-root-interval-recomposition] consistency violation: interval probability around helper-derived inverse endpoint disagrees with endpoint CDF recomposition input="
                            + p + " lhs=" + intervalByApi + " rhs=" + intervalByDifference
                            + " left=" + left + " right=" + right + " q=" + q
                            + " helperInitial=" + actualInitial + " mean=" + mean + " sd=" + sd);
                }
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         * The documented inverse-CDF contract requires inverseCumulativeProbability(p)
         * to return the quantile whose cumulative probability is p.  For the standard
         * normal distribution, p=0.9772498680518209 is CDF(2.0).  On the buggy build
         * the real production path through NormalDistributionImpl ->
         * AbstractContinuousDistribution.inverseCumulativeProbability ->
         * UnivariateRealSolverUtils.bracket throws MathException because an endpoint
         * root f(b)==0 is rejected as non-bracketing.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-known-quantile-symmetric-interval] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE / strategy (b): consistency cross-check on a masked helper-derived
         * quantity, using only real library calls.
         *
         * Contract / invariant asserted:
         *  - NormalDistributionImpl represents a normal distribution with the configured
         *    mean and standard deviation.
         *  - inverseCumulativeProbability(p) returns a quantile q whose cumulative
         *    probability is p.
         *  - A normal distribution is symmetric about its mean. Therefore, for any
         *    non-degenerate interval [a, mean] and its mirror [mean, 2*mean-a], the two
         *    interval probabilities must agree.
         *
         * Why this catches a throw-deleting patch:
         * The seed failure happens when the inverse-CDF bracketing helper reaches a root
         * exactly at an endpoint. A patch that merely suppresses the ConvergenceException
         * can return a plausible but wrong endpoint or leave the helper search geometry
         * inconsistent. We therefore obtain q from the real inverse-CDF path, mirror it
         * through the distribution's own mean, and compare the probability mass on the two
         * mirrored intervals using the distribution's real cumulativeProbability(x0,x1)
         * API. This is outside the already-covered round-trip/helper-bound families.
         */
        double mean = data.consumeInt(-5000, 5000) / 100.0;
        double sd = data.consumeInt(50, 3000) / 1000.0;
        boolean highSide = data.consumeBoolean();

        try {
            NormalDistributionImpl dist = new NormalDistributionImpl(mean, sd);

            /*
             * Build a probability from the concrete receiver's own helper summaries.
             * This deliberately steers the same real inverse-CDF bracketing path toward
             * values near the endpoint-root pattern without hand-building any function or
             * subclass: p = CDF(initial +/- 1), with the sign chosen so p lies on the
             * corresponding side of the mean.
             */
            double probeP = highSide ? 0.75 : 0.25;
            double initial = dist.getInitialDomain(probeP);
            double x = initial + (highSide ? 1.0 : -1.0);
            double p = dist.cumulativeProbability(x);

            if (Double.isNaN(p) || Double.isInfinite(p) || !(p > 1.0e-9 && p < 1.0 - 1.0e-9)) {
                return;
            }

            double q = dist.inverseCumulativeProbability(p);
            double mirror = 2.0 * mean - q;

            if (Double.isNaN(q) || Double.isInfinite(q) || Double.isNaN(mirror) || Double.isInfinite(mirror)) {
                return;
            }

            double left = Math.min(q, mirror);
            double right = Math.max(q, mirror);

            if (!(left < mean && mean < right)) {
                return;
            }

            double massLeft = dist.cumulativeProbability(left, mean);
            double massRight = dist.cumulativeProbability(mean, right);

            double intervalTolerance = 5.0e-8 + 5.0e-8 * Math.max(1.0, Math.max(Math.abs(massLeft), Math.abs(massRight)));
            if (Math.abs(massLeft - massRight) > intervalTolerance) {
                throw new RuntimeException("[oracle:normal-symmetric-interval-mass-around-inverse] metamorphic violation: mirrored interval probabilities around the normal mean disagree after inverse-CDF helper path input="
                        + p + " lhs=" + massLeft + " rhs=" + massRight
                        + " q=" + q + " mirror=" + mirror + " mean=" + mean + " sd=" + sd
                        + " initial=" + initial + " constructedX=" + x);
            }

            /*
             * Independent recomputation through a fresh, identically constructed receiver:
             * both real objects summarize the same distribution and the same mirrored
             * intervals, so their interval masses must agree. This is a consistency check
             * on reachable helper/output state rather than a hard-coded reference model.
             */
            NormalDistributionImpl fresh = new NormalDistributionImpl(mean, sd);
            double freshLeft = fresh.cumulativeProbability(left, mean);
            double freshRight = fresh.cumulativeProbability(mean, right);

            double freshTolerance = 5.0e-10 + 5.0e-10 * Math.max(1.0, Math.max(Math.abs(massLeft), Math.abs(freshLeft)));
            if (Math.abs(massLeft - freshLeft) > freshTolerance) {
                throw new RuntimeException("[oracle:normal-fresh-receiver-left-symmetric-interval-mass] consistency violation: fresh identical receiver disagrees on left mirrored interval mass after inverse-CDF path input="
                        + p + " lhs=" + massLeft + " rhs=" + freshLeft
                        + " left=" + left + " mean=" + mean + " q=" + q + " sd=" + sd);
            }

            freshTolerance = 5.0e-10 + 5.0e-10 * Math.max(1.0, Math.max(Math.abs(massRight), Math.abs(freshRight)));
            if (Math.abs(massRight - freshRight) > freshTolerance) {
                throw new RuntimeException("[oracle:normal-fresh-receiver-right-symmetric-interval-mass] consistency violation: fresh identical receiver disagrees on right mirrored interval mass after inverse-CDF path input="
                        + p + " lhs=" + massRight + " rhs=" + freshRight
                        + " right=" + right + " mean=" + mean + " q=" + q + " sd=" + sd);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         * Contract asserted: inverseCumulativeProbability(p) returns the quantile whose
         * cumulative probability is p. For the standard normal distribution,
         * p=0.9772498680518209 is CDF(2.0). This drives the real public
         * NormalDistribution API through NormalDistributionImpl and the production
         * AbstractContinuousDistribution inverse-CDF bracketing path.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-known-quantile-stateful-helper] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE / strategy (b): consistency cross-check on real helper quantities after
         * receiver state changes.
         *
         * Documented guarantees used:
         *  - NormalDistributionImpl is parameterized by mean and standard deviation; after
         *    setMean/setStandardDeviation, the receiver represents the distribution with
         *    those parameters.
         *  - inverseCumulativeProbability(p) returns a quantile q whose CDF is p.
         *  - getInitialDomain/getDomainLowerBound/getDomainUpperBound are the same real
         *    receiver's helper summaries for the inverse-CDF search, so a mutated receiver
         *    and a fresh receiver with the same final parameters must report the same
         *    summaries and the same inverse result.
         *
         * A throw-deleting or seed-special-casing patch can make the original public call
         * stop throwing while leaving cached or state-dependent helper values stale after
         * parameter mutation. These checks compare the mutated receiver against an
         * independently constructed real receiver, not against a hand-written model.
         */
        double initialMean = data.consumeInt(-10000, 10000) / 100.0;
        double initialSd = data.consumeInt(1, 10000) / 1000.0;
        double mutatedMean = data.consumeInt(-10000, 10000) / 100.0;
        double mutatedSd = data.consumeInt(1, 10000) / 1000.0;
        int side = data.consumeBoolean() ? 1 : -1;
        double z = side * (1.0 + data.consumeInt(0, 5000) / 1000.0);

        try {
            NormalDistributionImpl mutated = new NormalDistributionImpl(initialMean, initialSd);

            if (data.consumeBoolean()) {
                mutated.setMean(mutatedMean);
                mutated.setStandardDeviation(mutatedSd);
            } else {
                mutated.setStandardDeviation(mutatedSd);
                mutated.setMean(mutatedMean);
            }

            NormalDistributionImpl fresh = new NormalDistributionImpl(mutatedMean, mutatedSd);

            double x = mutatedMean + mutatedSd * z;
            double pFromMutated = mutated.cumulativeProbability(x);
            double pFromFresh = fresh.cumulativeProbability(x);

            if (!(pFromMutated > 1.0e-10 && pFromMutated < 1.0 - 1.0e-10)
                    || !(pFromFresh > 1.0e-10 && pFromFresh < 1.0 - 1.0e-10)
                    || Double.isNaN(pFromMutated) || Double.isNaN(pFromFresh)
                    || Double.isInfinite(pFromMutated) || Double.isInfinite(pFromFresh)) {
                return;
            }

            double cdfTolerance = 2.0e-12 + 2.0e-12 * Math.max(1.0, Math.max(Math.abs(pFromMutated), Math.abs(pFromFresh)));
            if (Math.abs(pFromMutated - pFromFresh) > cdfTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-cdf-parameter-consistency] consistency violation: mutated receiver CDF disagrees with fresh receiver using same final parameters input="
                        + x + " lhs=" + pFromMutated + " rhs=" + pFromFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd + " z=" + z);
            }

            double qMutated = mutated.inverseCumulativeProbability(pFromMutated);
            double qFresh = fresh.inverseCumulativeProbability(pFromMutated);

            double inverseTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(qMutated), Math.abs(qFresh)));
            if (Math.abs(qMutated - qFresh) > inverseTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-inverse-state-consistency] consistency violation: mutated receiver inverseCDF disagrees with fresh receiver using same final parameters input="
                        + pFromMutated + " lhs=" + qMutated + " rhs=" + qFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd + " x=" + x + " z=" + z);
            }

            double recoveryTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(qMutated), Math.abs(x)));
            if (Math.abs(qMutated - x) > recoveryTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-receiver-inverse-recovers-own-cdf] metamorphic violation: mutated receiver inverseCDF(CDF(x)) failed to recover constructed valid quantile input="
                        + pFromMutated + " lhs=" + qMutated + " rhs=" + x
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd + " z=" + z);
            }

            double initialMutated = mutated.getInitialDomain(pFromMutated);
            double initialFresh = fresh.getInitialDomain(pFromMutated);
            double lowerMutated = mutated.getDomainLowerBound(pFromMutated);
            double lowerFresh = fresh.getDomainLowerBound(pFromMutated);
            double upperMutated = mutated.getDomainUpperBound(pFromMutated);
            double upperFresh = fresh.getDomainUpperBound(pFromMutated);

            double helperTolerance = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(initialMutated), Math.abs(initialFresh)));
            if (Math.abs(initialMutated - initialFresh) > helperTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-initial-domain-state-consistency] consistency violation: mutated receiver getInitialDomain disagrees with fresh receiver using same final parameters input="
                        + pFromMutated + " lhs=" + initialMutated + " rhs=" + initialFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd);
            }

            helperTolerance = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(lowerMutated), Math.abs(lowerFresh)));
            if (Math.abs(lowerMutated - lowerFresh) > helperTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-lower-domain-state-consistency] consistency violation: mutated receiver getDomainLowerBound disagrees with fresh receiver using same final parameters input="
                        + pFromMutated + " lhs=" + lowerMutated + " rhs=" + lowerFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd);
            }

            helperTolerance = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(upperMutated), Math.abs(upperFresh)));
            if (Math.abs(upperMutated - upperFresh) > helperTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-upper-domain-state-consistency] consistency violation: mutated receiver getDomainUpperBound disagrees with fresh receiver using same final parameters input="
                        + pFromMutated + " lhs=" + upperMutated + " rhs=" + upperFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd);
            }

            if (Double.isNaN(initialMutated) || Double.isNaN(lowerMutated) || Double.isNaN(upperMutated)
                    || initialMutated < lowerMutated || initialMutated > upperMutated) {
                throw new RuntimeException("[oracle:normal-mutated-helper-initial-within-mutated-bounds] consistency violation: mutated receiver initial inverse-CDF search point outside its own stated bounds input="
                        + pFromMutated + " initial=" + initialMutated + " lower=" + lowerMutated + " upper=" + upperMutated
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }
</xref>

Function `bracket`:
<signature>
public static double[] bracket(UnivariateRealFunction function, double initial, double lowerBound, double upperBound, int maximumIterations) throws ConvergenceException, FunctionEvaluationException
</signature>
<code>
    public static double[] bracket(UnivariateRealFunction function,
            double initial, double lowerBound, double upperBound, 
            int maximumIterations) throws ConvergenceException, 
            FunctionEvaluationException {
        
        if (function == null) {
            throw MathRuntimeException.createIllegalArgumentException("function is null");
        }
        if (maximumIterations <= 0)  {
            throw MathRuntimeException.createIllegalArgumentException(
                  "bad value for maximum iterations number: {0}", maximumIterations);
        }
        if (initial < lowerBound || initial > upperBound || lowerBound >= upperBound) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "invalid bracketing parameters:  lower bound={0},  initial={1}, upper bound={2}",
                  lowerBound, initial, upperBound);
        }
        double a = initial;
        double b = initial;
        double fa;
        double fb;
        int numIterations = 0 ;
    
        do {
            a = Math.max(a - 1.0, lowerBound);
            b = Math.min(b + 1.0, upperBound);
            fa = function.value(a);
            
            fb = function.value(b);
            numIterations++ ;
        } while ((fa * fb > 0.0) && (numIterations < maximumIterations) && 
                ((a > lowerBound) || (b < upperBound)));
   
        if (fa * fb >= 0.0 ) {
            throw new ConvergenceException(
                      "number of iterations={0}, maximum iterations={1}, " +
                      "initial={2}, lower bound={3}, upper bound={4}, final a value={5}, " +
                      "final b value={6}, f(a)={7}, f(b)={8}",
                      numIterations, maximumIterations, initial,
                      lowerBound, upperBound, a, b, fa, fb);
        }
        
        return new double[]{a, b};
    }
</code>

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `NormalDistribution`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: org.apache.commons.math.MathException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `inverseCumulativeProbability`, `inverseCumulativeProbability`, `bracket` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself: for each constraint the documentation or the shown code places on an argument or on the receiver, establish it in the harness BEFORE the call rather than hoping the fuzzer satisfies it. For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: org.apache.commons.math.MathException
message: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0
thrown_at: org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability(AbstractContinuousDistribution.java:104)
</ground_truth_crash>
<failing_test class="org.apache.commons.math.distribution.NormalDistributionTest" method="testMath280">
    public void testMath280() throws MathException {
        NormalDistribution normal = new NormalDistributionImpl(0,1);
        double result = normal.inverseCumulativeProbability(0.9772498680518209);
        assertEquals(2.0, result, 1.0e-12);
    }
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.math.distribution.NormalDistributionTest::testMath280
org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.
The test method depends on the following from its test class — setUp, helper methods, constants, fixture files. Replicate this environment EXACTLY (register the same files, wire the same providers, use the same constants); do NOT improvise setup the test performs differently, and DROP any check whose setup you cannot replicate:
<test_support class="org.apache.commons.math.distribution.NormalDistributionTest">
// --- setUp() (test setup) ---
    @Override
    protected void setUp() throws Exception {
        super.setUp();
        setTolerance(1E-6);
    }
</test_support>

DOCUMENTED PRECONDITIONS / REJECTION CONTRACT of the touched method(s), from their javadoc. An input violating an @param constraint is INVALID — a documented @throws on it is CORRECT behaviour, never a finding. Build inputs that satisfy these constraints BY CONSTRUCTION (order/clamp/force them valid before the call) and assert only on those:
  - @param p the desired probability
  - @throws MathException if the inverse cumulative probability can not be
  - @throws IllegalArgumentException if <code>p</code> is not a valid
  - @param mean mean for this distribution
  - @param sd standard deviation for this distribution
  - @param mean for this distribution
  - @throws IllegalArgumentExcep
  - @param f the function.
  - @param x0 the lower bound for the interval.
  - @param x1 the upper bound for the interval.
  - @throws ConvergenceException if the iteration count was exceeded
  - @throws FunctionEvaluationException if an error occurs evaluating
  - @throws IllegalArgumentException if f is null or the endpoints do not
  - @param f the function
  - @param x0 the lower bound for the interval
  - @param x1 the upper bound for the interval
  - @param absoluteAccuracy the accuracy to be used by the solver
  - @throws ConvergenceException if the iteration count is exceeded
  - ... (further documented constraints elided)
REJECTION ORACLES — RE-PROBE AFTER EVERY STATE CHANGE. When you assert a documented rejection (asking for something absent, invalid or out of range MUST throw), run that probe again AFTER every call that changes the receiver's state — installing, registering, adding, removing, clearing — not once on the freshly built object. Mutate, then probe; mutate again, then probe again, asserting the SAME documented outcome each time. A correct rejection depends only on the probe itself being absent or invalid, never on unrelated receiver state, so it must hold in every state the object passes through; a patch that makes the rejection conditional on the container's contents, its size, or which slots are occupied diverges ONLY in the mutated states, so a probe placed before the mutations is silent on the buggy and the patched build alike. Draw WHICH slot/key/index each mutation targets, and HOW MANY mutations happen, from the FuzzedDataProvider — never from literals: fixed targets rebuild one shape every iteration, and the states where such a patch misbehaves (a gap between filled slots, an emptied container, a larger one) are never reached.

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- MathRuntimeException.createIllegalArgumentException(String, double, float, float)
- UnivariateRealFunction.<init>
- AbstractContinuousDistribution.getDomainLowerBound
- AbstractContinuousDistribution.getDomainUpperBound
- AbstractContinuousDistribution.getInitialDomain
- UnivariateRealSolverUtils.bracket
- UnivariateRealFunction.value
- MathException.<init>
- UnivariateRealSolverUtils.solve
- AbstractIntegerDistribution.cumulativeProbability
- MathRuntimeException.createIllegalArgumentException(String)
- MathRuntimeException.createIllegalArgumentException(String, int)
- ConvergenceException.<init>
- MathRuntimeException.buildMessage
</root_cause_reachable>
Already covered by earlier harnesses — target something different:
Functions covered:
- org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils.bracket
- org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability
- org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput
- org.apache.commons.math.distribution.NormalDistributionImpl.inverseCumulativeProbability
Crashes already found:
- java.lang.RuntimeException@org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput
If the crash you plan to reproduce has the SAME signature as one already listed above, this harness must instead win through a post-condition / metamorphic assertion (see the MANDATORY check below) — re-triggering an already-found signature adds no new evidence, and a campaign of identical crash reproducers is blind to patches that merely delete the throw.
Uncovered functions to steer toward:
- MathRuntimeException.createIllegalArgumentException(String, double, float, float)
- UnivariateRealFunction.<init>
- AbstractContinuousDistribution.getDomainLowerBound
- AbstractContinuousDistribution.getDomainUpperBound
- AbstractContinuousDistribution.getInitialDomain
- UnivariateRealSolverUtils.bracket
- UnivariateRealFunction.value
- MathException.<init>
- UnivariateRealSolverUtils.solve
- AbstractIntegerDistribution.cumulativeProbability
- MathRuntimeException.createIllegalArgumentException(String)
- MathRuntimeException.createIllegalArgumentException(String, int)
- ConvergenceException.<init>
- MathRuntimeException.buildMessage
Check FAMILIES already covered by accepted harnesses: {binomial-identical-receiver-inverse, binomial-interval-recomposition, binomial-inverse-cdf-lower-bound, binomial-inverse-minimality, binomial-inverse-support-bounds, normal-affine-inverse-consistency, normal-anchor-discrete-sibling, normal-anchor-math, normal-anchor-roundtrip, normal-fuzzed-inverse-roundtrip, normal-fuzzed-known-source-quantile, normal-helper-initial-within-bounds, normal-identical-initial-helper, normal-identical-inverse-helper-path, normal-identical-lower-helper, normal-identical-upper-helper}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): java.lang.RuntimeException@org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (b) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a later step absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. The shape of such a check is given under CONSISTENCY CHECKS below; pick the quantity from the API in front of you. Use a tolerance for floating-point estimates, so a CORRECT implementation never fires.

GUARDRAIL (all options): only assert a property that holds for EVERY correct implementation. If you cannot state one, exercise the path WITHOUT asserting — an assertion you can't justify false-positives on a correct patch.
CONSISTENCY CHECKS (these directly support strategy (b) — a summary a defect can leave wrong while the top-level output is masked). Identify from the API IN FRONT OF YOU which exposed values can be cross-checked against an independent computation — a reported aggregate vs a recomputation from the object's own output, a value vs the object's own stated bounds — and for at least one, throw on a mismatch beyond tolerance. These are SOUND (a summary must match the data it summarises), so they will not fire on a correct implementation.
WHAT DOES NOT COUNT: asserting the reported value is finite, non-NaN, non-null, or that no exception was thrown is NOT a consistency check — every wrong-but-finite value passes those, so they can never catch this class of bug. A valid check COMPARES the reported value against a second, independently obtained quantity: the object's own stated bounds, or a recomputation from the object's own output.
SHAPE OF A VALID CHECK (a schema — instantiate every <placeholder> with real calls from the API above):

    var reported = <the value the object claims>;
    var independent = <the SAME quantity obtained a second, independent way>;
    if (<reported disagrees with independent beyond a generous tolerance>)
        throw new com.code_intelligence.jazzer.api.FuzzerSecurityIssueLow("[oracle:<short-id>] consistency violation: " + <both values>);

Ways to obtain the independent value — each sound for ANY correct implementation of ANY library:
  1. LIMITS THE OBJECT ITSELF STATES: a summary of data must lie within that data's own reported extremes (lower/upper, min/max, first/last, 0..capacity).
  2. RECOMPUTATION FROM THE OBJECT'S OWN OUTPUT: aggregate many values/elements the same object produces and compare the aggregate to the reported summary.
  3. A SECOND, IDENTICALLY-CONSTRUCTED OBJECT (or a fresh recomputation of a cached value): both must report the same thing.

Use enough items and a generous tolerance (a few percent, or several standard errors) so noise on a CORRECT implementation never fires; a genuinely wrong value is typically off by far more than any sane tolerance.

POST-CONDITION / METAMORPHIC CHECK (MANDATORY — catches wrong-output bugs that never throw):
ASSUME THE ADVERSARY. The patch under analysis may 'fix' the bug by simply (a) deleting the throw / bookkeeping statement, (b) adding a guard that makes the crashing branch unreachable (and with it the branch's intended behaviour), or (c) replacing the failing operation with one that silently does the wrong thing. In all three worlds NO exception ever fires and a crash-only harness passes the patch. Therefore, in addition to reproducing the ground-truth failure, your harness MUST assert at least ONE observable post-condition from the documented contract of the patched method that such a patch would violate: read the method's documentation and the body shown above, find what the call is documented to leave true about its result or about the receiver's state (an ordering, a size or count, a flag, the returned value), and check that it is true after the call. State in a comment WHICH contract guarantee you assert and WHY a throw-deleting patch would break it. A harness that only reproduces the crash is incomplete.

Prefer a post-condition you can read directly off the API after the call. Where none is observable, use ONE metamorphic relation — a relation between two related calls of the target that must hold for ANY correct implementation: compute both sides from REAL library calls on the fuzzed input, and throw if they disagree.
- Round-trip / inverse: f(g(x)) == x, where the API documents g as the inverse of f.
- Idempotence: f(f(x)) == f(x), where the API documents f as producing a canonical or normalised form.
- Equivalent inputs: two inputs the documentation says are treated alike must map to the same result.
- Composition / split: where the documentation defines f on a combined input in terms of f on its parts, the two must agree.
- Oracle from the input itself: when the fuzzed input is CONSTRUCTED from a known value, the result must recover that value.
Which of these applies, and to which calls, is for you to work out from the API in front of you: the shapes above are schemas, not suggestions that this particular code has such a pair.

HYGIENE RULES — violating these fires on CORRECT patches (a false positive, the worst outcome):
- If EITHER side of a relation, or the call preceding a post-condition read, throws anything at all, the check does not apply to that input: catch it, skip the check, return normally. NEVER convert a caught exception into a violation — an exception is a rejection, not a wrong answer.
- Before asserting a relation or post-condition, cite in a comment the documented guarantee (javadoc sentence, class contract, or invariant visible in the code shown above) that makes it hold for EVERY correct implementation, including edge cases: null elements, empty inputs, duplicates, no-solution inputs. If you cannot cite one, do not assert it.
- FENCE DEGENERATE INPUTS: construct the inputs you assert on to be non-degenerate BY CONSTRUCTION — non-empty, non-blank, at least one element where elements are iterated. Contracts are routinely silent about the empty/blank case (a correct implementation may legitimately do nothing there), so a relation whose ONLY violations occur on degenerate inputs is testing unspecified behaviour and will be rejected in review. Assert on the degenerate case ONLY when the documented contract explicitly covers it — and cite that sentence.
- FENCE EXTREME MAGNITUDES the same way: keep the numeric values you assert on inside the range the documented contract covers, by construction. Near the limits of the numeric type a CORRECT implementation's arithmetic legitimately overflows or loses precision, so an assertion whose only violations occur at such magnitudes accuses correct code. A contract that really is broken is broken at ordinary magnitudes too.
- CONDITIONAL SIDE EFFECTS ARE NOT UNCONDITIONAL. If the method performs an observable side effect (adds to a collection, increments a counter, populates a cache, sets a field) only INSIDE guards — nested `if`s on collaborator or field state, not just on the input — you may assert that side effect happened ONLY after your harness has established EVERY one of those guard conditions. A correct implementation legitimately does nothing when any guard is unmet, so 'the effect always happens after the call' is unsound and fires on correct patches. Read the shown method body: satisfy each guard on the path to the effect, or do not assert the effect.
- Use only real library calls for BOTH sides (no hand-rolled reference implementation).
- On violation, `throw new RuntimeException("[oracle:<short-id>] metamorphic violation: <which relation> input=<...> lhs=<...> rhs=<...>")` with the concrete values, so a reviewer can replay the disagreement. The [oracle:<short-id>] prefix is MANDATORY (checked mechanically) — an un-named alarm is invisible to the per-check acceptance machinery. Jazzer reports the throw as a finding, the same as a crash.

Use ONLY these FuzzedDataProvider methods (no invented overloads):

    int     consumeInt()                    // any int
    int     consumeInt(int min, int max)    // inclusive
    byte    consumeByte()
    boolean consumeBoolean()
    String  consumeString(int maxLength)    // ONE arg
    String  consumeAsciiString(int maxLength)
    String  consumeRemainingAsString()
    byte[]  consumeBytes(int maxLength)
    byte[]  consumeRemainingAsBytes()
    int     remainingBytes()


Complete the skeleton below. Fill in ONLY the `// >>> YOUR CODE HERE <<<` region. Do NOT change the package, import, class name, or entrypoint. Do NOT add a `main` method. Add extra imports only if javac requires them, directly below the existing import.
<skeleton>
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~9,825 chars)</summary>

```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         * The inverse-CDF contract requires inverseCumulativeProbability(p) to return
         * the quantile whose cumulativeProbability is p. For the standard normal,
         * p=0.9772498680518209 is CDF(2.0). On the buggy build the real production
         * AbstractContinuousDistribution bracketing path rejects an endpoint root and
         * throws MathException.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-known-quantile-standardization] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
        } catch (org.apache.commons.math.MathException t) {
            boolean root = false;
            for (StackTraceElement e : t.getStackTrace()) {
                String c = e.getClassName();
                String m = e.getMethodName();
                if (("inverseCumulativeProbability".equals(m) && c.startsWith("org.apache.commons.math.distribution."))
                        || ("bracket".equals(m) && c.equals("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"))
                        || ("solve".equals(m) && c.equals("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"))
                        || ("value".equals(m) && c.startsWith("org.apache.commons.math.distribution."))) {
                    root = true;
                    break;
                }
            }
            if (root) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            String msg = t.getMessage();
            if (msg != null && msg.startsWith("[oracle:")) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE / strategy (b): consistency cross-check on related quantities computed
         * independently from real library receivers.
         *
         * Contract asserted:
         *  - inverseCumulativeProbability(p) returns q with CDF(q) == p.
         *  - NormalDistributionImpl(mean, sd) is the affine transformation of the
         *    standard normal distribution, so CDF_mean,sd(x) must equal
         *    CDF_0,1((x - mean) / sd).
         *  - A normal distribution is symmetric around its configured mean, so
         *    CDF(mean + d) + CDF(mean - d) == 1 for ordinary finite d.
         *
         * These checks are intentionally not just "no throw": if a band-aid patch masks
         * the endpoint-root ConvergenceException but returns a wrong quantile or leaves a
         * helper-derived value inconsistent, the independent standard-normal and symmetry
         * computations expose the wrong output.
         */
        double mean = data.consumeInt(-10000, 10000) / 100.0;
        double sd = data.consumeInt(10, 10000) / 1000.0;
        boolean upperSide = data.consumeBoolean();

        try {
            NormalDistributionImpl dist = new NormalDistributionImpl(mean, sd);
            NormalDistributionImpl standard = new NormalDistributionImpl(0.0, 1.0);

            double probeP = upperSide ? 0.75 : 0.25;
            double initial = dist.getInitialDomain(probeP);
            double constructedX = initial + (upperSide ? 1.0 : -1.0);

            if (Double.isNaN(initial) || Double.isInfinite(initial)
                    || Double.isNaN(constructedX) || Double.isInfinite(constructedX)) {
                return;
            }

            double p = dist.cumulativeProbability(constructedX);
            if (Double.isNaN(p) || Double.isInfinite(p) || !(p > 1.0e-9 && p < 1.0 - 1.0e-9)) {
                return;
            }

            double q = dist.inverseCumulativeProbability(p);
            if (Double.isNaN(q) || Double.isInfinite(q)) {
                return;
            }

            double distCdfAtQ = dist.cumulativeProbability(q);
            double zOfQ = (q - mean) / sd;
            double standardCdfAtZ = standard.cumulativeProbability(zOfQ);

            double standardizationTolerance = 2.0e-10 + 2.0e-10 * Math.max(1.0, Math.max(Math.abs(distCdfAtQ), Math.abs(standardCdfAtZ)));
            if (Math.abs(distCdfAtQ - standardCdfAtZ) > standardizationTolerance) {
                throw new RuntimeException("[oracle:normal-inverse-output-standardized-cdf-consistency] consistency violation: CDF of inverse output disagrees with independently standardized normal CDF input="
                        + p + " lhs=" + distCdfAtQ + " rhs=" + standardCdfAtZ
                        + " q=" + q + " z=" + zOfQ + " mean=" + mean + " sd=" + sd
                        + " initial=" + initial + " constructedX=" + constructedX);
            }

            double d = Math.abs(q - mean);
            if (d > 1.0e-12 && d < 8.0 * sd) {
                double high = mean + d;
                double low = mean - d;
                double cdfHigh = dist.cumulativeProbability(high);
                double cdfLow = dist.cumulativeProbability(low);
                double complement = cdfHigh + cdfLow;

                double symmetryTolerance = 5.0e-8 + 5.0e-8 * Math.max(1.0, Math.abs(complement));
                if (Math.abs(complement - 1.0) > symmetryTolerance) {
                    throw new RuntimeException("[oracle:normal-inverse-output-mirror-cdf-complement] metamorphic violation: normal CDF values at mirrored points around the mean are not complementary after inverse-CDF helper path input="
                            + p + " lhs=" + complement + " rhs=1.0"
                            + " q=" + q + " low=" + low + " high=" + high
                            + " cdfLow=" + cdfLow + " cdfHigh=" + cdfHigh
                            + " mean=" + mean + " sd=" + sd + " initial=" + initial
                            + " constructedX=" + constructedX);
                }
            }

            double recoveredZ = (q - mean) / sd;
            double pFromStandardRecovered = standard.cumulativeProbability(recoveredZ);
            double pFromOriginal = dist.cumulativeProbability(q);
            double recomputeTolerance = 2.0e-10 + 2.0e-10 * Math.max(1.0, Math.max(Math.abs(pFromOriginal), Math.abs(pFromStandardRecovered)));
            if (Math.abs(pFromOriginal - pFromStandardRecovered) > recomputeTolerance) {
                throw new RuntimeException("[oracle:normal-recovered-z-cdf-recomposition] consistency violation: probability recomputed from recovered standardized quantile disagrees with original receiver input="
                        + p + " lhs=" + pFromOriginal + " rhs=" + pFromStandardRecovered
                        + " q=" + q + " recoveredZ=" + recoveredZ
                        + " mean=" + mean + " sd=" + sd);
            }
        } catch (org.apache.commons.math.MathException t) {
            boolean root = false;
            for (StackTraceElement e : t.getStackTrace()) {
                String c = e.getClassName();
                String m = e.getMethodName();
                if (("inverseCumulativeProbability".equals(m) && c.startsWith("org.apache.commons.math.distribution."))
                        || ("bracket".equals(m) && c.equals("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"))
                        || ("solve".equals(m) && c.equals("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"))
                        || ("value".equals(m) && c.startsWith("org.apache.commons.math.distribution."))
                        || ("getInitialDomain".equals(m) && c.startsWith("org.apache.commons.math.distribution."))
                        || ("getDomainLowerBound".equals(m) && c.startsWith("org.apache.commons.math.distribution."))
                        || ("getDomainUpperBound".equals(m) && c.startsWith("org.apache.commons.math.distribution."))) {
                    root = true;
                    break;
                }
            }
            if (root) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            String msg = t.getMessage();
            if (msg != null && msg.startsWith("[oracle:")) {
                throw t;
            }
            boolean root = false;
            for (StackTraceElement e : t.getStackTrace()) {
                String c = e.getClassName();
                String m = e.getMethodName();
                if (("inverseCumulativeProbability".equals(m) && c.startsWith("org.apache.commons.math.distribution."))
                        || ("bracket".equals(m) && c.equals("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"))
                        || ("solve".equals(m) && c.equals("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"))
                        || ("value".equals(m) && c.startsWith("org.apache.commons.math.distribution."))) {
                    root = true;
                    break;
                }
            }
            if (root) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }
}
```

</details>

---
## [9] ⚙️ harness-attempt · `attempt_003`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.RuntimeException: org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upp…

---
## [10] 🧠 LLM call — **harness generation** — model `gpt-5.5`
<details><summary>▸ Prompt (2 message(s), ~74,077 chars, 1 new)</summary>

- *[system] message: identical to step [4] — not reprinted*
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.math.distribution` (`package org.apache.commons.math.distribution;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Math_85_buggy`. A patch for the bug shown below is under analysis, but its diff is deliberately NOT shown to you. The functions listed are the ones the bug's failing test implicates (where it throws, or what it calls). Wherever these instructions say "the patched method(s)", "the patched code" or "the patched line", read: these target functions and the fault the failing test exposes in them. Your harness must call those functions so that behaviour is reachable from the fuzz entrypoint.

Patch under analysis: (diff withheld — work from the failing test and the target functions below)

Available imports from the modified file (copy exactly when you need these types):
<source_imports>
import java.io.Serializable;
import org.apache.commons.math.ConvergenceException;
import org.apache.commons.math.FunctionEvaluationException;
import org.apache.commons.math.MathException;
import org.apache.commons.math.MathRuntimeException;
import org.apache.commons.math.analysis.UnivariateRealFunction;
import org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils;
import org.apache.commons.math.MaxIterationsExceededException;
import org.apache.commons.math.special.Erf;
</source_imports>

Function `inverseCumulativeProbability`:
<signature>
public double inverseCumulativeProbability(double p) throws MathException
</signature>
<code>
    public double inverseCumulativeProbability(final double p)
        throws MathException {
        if (p < 0.0 || p > 1.0) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "{0} out of [{1}, {2}] range", p, 0.0, 1.0);
        }

        // by default, do simple root finding using bracketing and default solver.
        // subclasses can override if there is a better method.
        UnivariateRealFunction rootFindingFunction =
            new UnivariateRealFunction() {
            public double value(double x) throws FunctionEvaluationException {
                try {
                    return cumulativeProbability(x) - p;
                } catch (MathException ex) {
                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());
                }
            }
        };
              
        // Try to bracket root, test domain endoints if this fails     
        double lowerBound = getDomainLowerBound(p);
        double upperBound = getDomainUpperBound(p);
        double[] bracket = null;
        try {
            bracket = UnivariateRealSolverUtils.bracket(
                    rootFindingFunction, getInitialDomain(p),
                    lowerBound, upperBound);
        }  catch (ConvergenceException ex) {
            /* 
             * Check domain endpoints to see if one gives value that is within
             * the default solver's defaultAbsoluteAccuracy of 0 (will be the
             * case if density has bounded support and p is 0 or 1).
             * 
             * TODO: expose the default solver, defaultAbsoluteAccuracy as
             * a constant.
             */ 
            if (Math.abs(rootFindingFunction.value(lowerBound)) < 1E-6) {
                return lowerBound;
            }
            if (Math.abs(rootFindingFunction.value(upperBound)) < 1E-6) {
                return upperBound;
            }     
            // Failed bracket convergence was not because of corner solution
            throw new MathException(ex);
        }

        // find root
        double root = UnivariateRealSolverUtils.solve(rootFindingFunction,
                bracket[0],bracket[1]);
        return root;
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
@Override
    public double inverseCumulativeProbability(double p) throws MathException {
        if (p == 0) {
            return 0;
        } else if (p == 1) {
            return 1;
        } else {
            return super.inverseCumulativeProbability(p);
        }
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p)
        throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
        throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return Double.NEGATIVE_INFINITY;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
Methods called by `inverseCumulativeProbability` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="cumulativeProbability" from="AbstractIntegerDistribution.java" abstract="true">
<signature>
abstract public double cumulativeProbability(int x) throws MathException
</signature>
<contract>
    abstract public double cumulativeProbability(int x) throws MathException;
</contract>
<implementation in="AbstractDistribution.java">
    public double cumulativeProbability(double x0, double x1)
        throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        return cumulativeProbability(x1) - cumulativeProbability(x0);
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(double x) throws MathException {
        return cumulativeProbability((int) Math.floor(x));  
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(double x0, double x1)
        throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        if (Math.floor(x0) < x0) {
            return cumulativeProbability(((int) Math.floor(x0)) + 1,
               (int) Math.floor(x1)); // don't want to count mass below x0
        } else { // x0 is mathematical integer, so use as is
            return cumulativeProbability((int) Math.floor(x0),
                (int) Math.floor(x1)); 
        }
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(int x0, int x1) throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        return cumulativeProbability(x1) - cumulativeProbability(x0 - 1);
    }
</implementation>
</callee>
<callee name="getDomainLowerBound" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getDomainLowerBound(double p)
</signature>
<contract>
    protected abstract double getDomainLowerBound(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        return 0;
    }
</implementation>
<implementation in="BinomialDistributionImpl.java">
    protected int getDomainLowerBound(double p) {
        return -1;
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        double ret;

        if (p < .5) {
            ret = -Double.MAX_VALUE;
        } else {
            ret = getMedian();
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        return Double.MIN_VALUE * getGamma().getBeta();
    }
</implementation>
</callee>
<callee name="getDomainUpperBound" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getDomainUpperBound(double p)
</signature>
<contract>
    protected abstract double getDomainUpperBound(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        return 1;
    }
</implementation>
<implementation in="BinomialDistributionImpl.java">
    protected int getDomainUpperBound(double p) {
        return getNumberOfTrials();
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        double ret;

        if (p < .5) {
            ret = getMedian();
        } else {
            ret = Double.MAX_VALUE;
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        // NOTE: chi squared is skewed to the left
        // NOTE: therefore, P(X < &mu;) > .5

        double ret;

        if (p < .5) {
            // use mean
            ret = getDegreesOfFreedom();
        } else {
            // use max
            ret = Double.MAX_VALUE;
        }
        
        return ret;
    }
</implementation>
</callee>
<callee name="getInitialDomain" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getInitialDomain(double p)
</signature>
<contract>
    protected abstract double getInitialDomain(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getInitialDomain(double p) {
        return p;
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getInitialDomain(double p) {
        double ret;

        if (p < .5) {
            ret = getMedian() - getScale();
        } else if (p > .5) {
            ret = getMedian() + getScale();
        } else {
            ret = getMedian();
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getInitialDomain(double p) {
        // NOTE: chi squared is skewed to the left
        // NOTE: therefore, P(X < &mu;) > .5
        
        double ret;

        if (p < .5) {
            // use 1/2 mean
            ret = getDegreesOfFreedom() * .5;
        } else {
            // use mean
            ret = getDegreesOfFreedom();
        }
        
        return ret;
    }
</implementation>
<implementation in="ExponentialDistributionImpl.java">
    protected double getInitialDomain(double p) {
        // TODO: try to improve on this estimate
        // TODO: what should really happen here is not derive from AbstractContinuousDistribution
        // TODO: because the inverse cumulative distribution is simple.
        // Exponential is skewed to the left, therefore, P(X < &mu;) > .5
        if (p < .5) {
            // use 1/2 mean
            return getMean() * .5;
        } else {
            // use mean
            return getMean();
        }
    }
</implementation>
</callee>
<callee name="value" from="AbstractContinuousDistribution.java">
<signature>
public double value(double x) throws FunctionEvaluationException
</signature>
<code>
            public double value(double x) throws FunctionEvaluationException {
                try {
                    return cumulativeProbability(x) - p;
                } catch (MathException ex) {
                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());
                }
            }
</code>
</callee>

Function `inverseCumulativeProbability`:
<signature>
public double inverseCumulativeProbability(double p) throws MathException
</signature>
<code>
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return Double.NEGATIVE_INFINITY;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         *
         * Contract asserted by the failing test and by inverseCumulativeProbability:
         * the returned quantile q must satisfy CDF(q) ~= p. For the standard normal
         * distribution, p=0.9772498680518209 is CDF(2.0). This drives the real public
         * NormalDistribution API through NormalDistributionImpl and the production
         * AbstractContinuousDistribution inverse-CDF bracketing path. On the buggy build,
         * UnivariateRealSolverUtils.bracket rejects the endpoint root f(b)==0 and the
         * call throws MathException from AbstractContinuousDistribution.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-math280] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
            double pAgain = normal.cumulativeProbability(q);
            if (Math.abs(pAgain - 0.9772498680518209) > 1.0e-10) {
                throw new RuntimeException("[oracle:normal-anchor-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees input=0.9772498680518209 lhs=" + pAgain + " rhs=0.9772498680518209 q=" + q);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE, strategy (b): consistency cross-check on masked helper quantities.
         *
         * Documented guarantee asserted: inverseCumulativeProbability(p) returns a
         * quantile q whose cumulative probability is p. We build p from this same real
         * distribution's CDF at an ordinary finite x, so a correct implementation is
         * obliged to accept p and recover x within numerical tolerance. A throw-deleting
         * patch could hide the original ConvergenceException while returning a wrong
         * quantile.
         *
         * Helper consistency asserted: getInitialDomain/getDomainLowerBound/
         * getDomainUpperBound are the real inverse-CDF search summaries used by
         * AbstractContinuousDistribution. For two independently constructed
         * NormalDistributionImpl receivers with identical parameters, these summaries
         * and the inverse-CDF result must agree. This compares real library outputs
         * against a second real receiver, not against a hand-built model.
         */
        double mean = data.consumeInt(-10000, 10000) / 100.0;
        double sd = data.consumeInt(1, 10000) / 1000.0;
        int sign = data.consumeBoolean() ? 1 : -1;
        double z = sign * (0.25 + data.consumeInt(0, 5750) / 1000.0);

        try {
            NormalDistributionImpl dist = new NormalDistributionImpl(mean, sd);
            NormalDistributionImpl same = new NormalDistributionImpl(mean, sd);
            NormalDistributionImpl standard = new NormalDistributionImpl(0.0, 1.0);

            double x = mean + sd * z;
            double p = dist.cumulativeProbability(x);

            if (Double.isNaN(p) || Double.isInfinite(p) || !(p > 1.0e-10 && p < 1.0 - 1.0e-10)) {
                return;
            }

            double q = dist.inverseCumulativeProbability(p);
            double roundTrip = dist.cumulativeProbability(q);

            if (Math.abs(roundTrip - p) > 5.0e-7) {
                throw new RuntimeException("[oracle:normal-fuzzed-inverse-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees input="
                        + p + " lhs=" + roundTrip + " rhs=" + p + " q=" + q + " mean=" + mean + " sd=" + sd + " z=" + z);
            }

            double recoveryTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(x)));
            if (Math.abs(q - x) > recoveryTolerance) {
                throw new RuntimeException("[oracle:normal-fuzzed-known-source-quantile] metamorphic violation: inverseCDF(CDF(x)) did not recover constructed valid quantile input="
                        + p + " lhs=" + q + " rhs=" + x + " mean=" + mean + " sd=" + sd + " z=" + z);
            }

            /*
             * Metamorphic relation for any correct normal implementation: changing
             * location and scale is affine, so inv_N(mean,sd)(p) must equal
             * mean + sd * inv_N(0,1)(p). Both sides are computed through the real
             * library inverse-CDF entry point.
             */
            double standardQ = standard.inverseCumulativeProbability(p);
            double affineExpected = mean + sd * standardQ;
            double affineTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(affineExpected)));
            if (Math.abs(q - affineExpected) > affineTolerance) {
                throw new RuntimeException("[oracle:normal-affine-inverse-consistency] metamorphic violation: normal inverseCDF is not affine under location/scale transformation input="
                        + p + " lhs=" + q + " rhs=" + affineExpected + " standardQuantile=" + standardQ + " mean=" + mean + " sd=" + sd);
            }

            double initial = dist.getInitialDomain(p);
            double lower = dist.getDomainLowerBound(p);
            double upper = dist.getDomainUpperBound(p);

            if (Double.isNaN(initial) || Double.isNaN(lower) || Double.isNaN(upper) || initial < lower || initial > upper) {
                throw new RuntimeException("[oracle:normal-helper-initial-within-bounds] consistency violation: inverse-CDF initial search point outside stated domain input="
                        + p + " initial=" + initial + " lower=" + lower + " upper=" + upper + " mean=" + mean + " sd=" + sd);
            }

            double sameInitial = same.getInitialDomain(p);
            double sameLower = same.getDomainLowerBound(p);
            double sameUpper = same.getDomainUpperBound(p);

            double tol = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(initial), Math.abs(sameInitial)));
            if (Math.abs(initial - sameInitial) > tol) {
                throw new RuntimeException("[oracle:normal-identical-initial-helper] consistency violation: identically constructed normal distributions disagree on getInitialDomain input="
                        + p + " lhs=" + initial + " rhs=" + sameInitial + " mean=" + mean + " sd=" + sd);
            }

            tol = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(lower), Math.abs(sameLower)));
            if (Math.abs(lower - sameLower) > tol) {
                throw new RuntimeException("[oracle:normal-identical-lower-helper] consistency violation: identically constructed normal distributions disagree on getDomainLowerBound input="
                        + p + " lhs=" + lower + " rhs=" + sameLower + " mean=" + mean + " sd=" + sd);
            }

            tol = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(upper), Math.abs(sameUpper)));
            if (Math.abs(upper - sameUpper) > tol) {
                throw new RuntimeException("[oracle:normal-identical-upper-helper] consistency violation: identically constructed normal distributions disagree on getDomainUpperBound input="
                        + p + " lhs=" + upper + " rhs=" + sameUpper + " mean=" + mean + " sd=" + sd);
            }

            double sameQ = same.inverseCumulativeProbability(p);
            tol = 1.0e-9 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(sameQ)));
            if (Math.abs(q - sameQ) > tol) {
                throw new RuntimeException("[oracle:normal-identical-inverse-helper-path] consistency violation: fresh identical NormalDistributionImpl receiver reports a different inverse-CDF quantile input="
                        + p + " lhs=" + q + " rhs=" + sameQ + " mean=" + mean + " sd=" + sd);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         * Contract asserted: inverseCumulativeProbability(p) returns the quantile x whose
         * cumulativeProbability(x) is p. For N(0,1), p=0.9772498680518209 is CDF(2.0).
         * On the buggy build, the real AbstractContinuousDistribution path rejects a
         * bracket whose upper endpoint is exactly a root and throws MathException.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-endpoint-root-regression] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE / strategy (b): consistency cross-check on a masked helper path.
         *
         * The shown inverse-CDF implementation brackets by expanding one unit from
         * getInitialDomain(p). For NormalDistributionImpl on the upper half, a probability
         * constructed as CDF(getInitialDomain(p)+1) makes the first expanded upper bracket
         * endpoint itself the exact root. A correct implementation must accept that endpoint
         * root and return a quantile whose CDF is the original probability.
         *
         * Independent post-condition: AbstractDistribution defines interval probability as
         * cumulativeProbability(x0, x1) == CDF(x1) - CDF(x0). Around the same helper-derived
         * endpoint, the interval API and endpoint-CDF recomposition must agree. A patch that
         * merely masks the top-level throw while leaving the endpoint/root helper path wrong
         * can still violate one of these observable relations.
         */
        double mean = data.consumeInt(-2000, 2000) / 100.0;
        double sd = data.consumeInt(50, 5000) / 1000.0;

        try {
            NormalDistributionImpl dist = new NormalDistributionImpl(mean, sd);
            NormalDistributionImpl twin = new NormalDistributionImpl(mean, sd);

            double seedProbability = 0.75;
            double initial = dist.getInitialDomain(seedProbability);
            double lower = dist.getDomainLowerBound(seedProbability);
            double upper = dist.getDomainUpperBound(seedProbability);

            if (Double.isNaN(initial) || Double.isNaN(lower) || Double.isNaN(upper)
                    || Double.isInfinite(initial) || initial < lower || initial > upper) {
                return;
            }

            double endpointRootX = initial + 1.0;
            double p = dist.cumulativeProbability(endpointRootX);

            if (!(p > 1.0e-8 && p < 1.0 - 1.0e-8)
                    || Double.isNaN(p) || Double.isInfinite(p)) {
                return;
            }

            double actualInitial = dist.getInitialDomain(p);
            double actualUpper = dist.getDomainUpperBound(p);
            double actualLower = dist.getDomainLowerBound(p);

            if (Double.isNaN(actualInitial) || Double.isNaN(actualLower) || Double.isNaN(actualUpper)
                    || Double.isInfinite(actualInitial)
                    || actualInitial < actualLower || actualInitial > actualUpper) {
                throw new RuntimeException("[oracle:normal-endpoint-root-helper-bounds-consistency] consistency violation: inverse-CDF helper initial point outside stated bounds input="
                        + p + " initial=" + actualInitial + " lower=" + actualLower + " upper=" + actualUpper
                        + " mean=" + mean + " sd=" + sd);
            }

            double q = dist.inverseCumulativeProbability(p);

            double recoveryTolerance = 8.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(endpointRootX)));
            if (Math.abs(q - endpointRootX) > recoveryTolerance) {
                throw new RuntimeException("[oracle:normal-endpoint-bracket-root-recovery] metamorphic violation: inverseCDF(CDF(helperInitial+1)) did not recover the constructed endpoint root input="
                        + p + " lhs=" + q + " rhs=" + endpointRootX
                        + " helperInitial=" + initial + " mean=" + mean + " sd=" + sd);
            }

            double roundTrip = dist.cumulativeProbability(q);
            if (Math.abs(roundTrip - p) > 5.0e-7) {
                throw new RuntimeException("[oracle:normal-endpoint-bracket-root-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees for helper-derived endpoint root input="
                        + p + " lhs=" + roundTrip + " rhs=" + p
                        + " q=" + q + " helperInitial=" + initial + " mean=" + mean + " sd=" + sd);
            }

            double twinQ = twin.inverseCumulativeProbability(p);
            double twinTolerance = 8.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(twinQ)));
            if (Math.abs(q - twinQ) > twinTolerance) {
                throw new RuntimeException("[oracle:normal-endpoint-root-twin-receiver-consistency] consistency violation: identically constructed receiver disagrees on helper-derived endpoint-root inverseCDF input="
                        + p + " lhs=" + q + " rhs=" + twinQ
                        + " helperInitial=" + initial + " mean=" + mean + " sd=" + sd);
            }

            double left = Math.min(actualInitial, q);
            double right = Math.max(actualInitial, q);
            if (right > left) {
                double intervalByApi = dist.cumulativeProbability(left, right);
                double intervalByDifference = dist.cumulativeProbability(right) - dist.cumulativeProbability(left);
                double intervalTolerance = 2.0e-10 + 2.0e-10 * Math.max(1.0, Math.max(Math.abs(intervalByApi), Math.abs(intervalByDifference)));
                if (Math.abs(intervalByApi - intervalByDifference) > intervalTolerance) {
                    throw new RuntimeException("[oracle:normal-endpoint-root-interval-recomposition] consistency violation: interval probability around helper-derived inverse endpoint disagrees with endpoint CDF recomposition input="
                            + p + " lhs=" + intervalByApi + " rhs=" + intervalByDifference
                            + " left=" + left + " right=" + right + " q=" + q
                            + " helperInitial=" + actualInitial + " mean=" + mean + " sd=" + sd);
                }
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         * The documented inverse-CDF contract requires inverseCumulativeProbability(p)
         * to return the quantile whose cumulative probability is p.  For the standard
         * normal distribution, p=0.9772498680518209 is CDF(2.0).  On the buggy build
         * the real production path through NormalDistributionImpl ->
         * AbstractContinuousDistribution.inverseCumulativeProbability ->
         * UnivariateRealSolverUtils.bracket throws MathException because an endpoint
         * root f(b)==0 is rejected as non-bracketing.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-known-quantile-symmetric-interval] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE / strategy (b): consistency cross-check on a masked helper-derived
         * quantity, using only real library calls.
         *
         * Contract / invariant asserted:
         *  - NormalDistributionImpl represents a normal distribution with the configured
         *    mean and standard deviation.
         *  - inverseCumulativeProbability(p) returns a quantile q whose cumulative
         *    probability is p.
         *  - A normal distribution is symmetric about its mean. Therefore, for any
         *    non-degenerate interval [a, mean] and its mirror [mean, 2*mean-a], the two
         *    interval probabilities must agree.
         *
         * Why this catches a throw-deleting patch:
         * The seed failure happens when the inverse-CDF bracketing helper reaches a root
         * exactly at an endpoint. A patch that merely suppresses the ConvergenceException
         * can return a plausible but wrong endpoint or leave the helper search geometry
         * inconsistent. We therefore obtain q from the real inverse-CDF path, mirror it
         * through the distribution's own mean, and compare the probability mass on the two
         * mirrored intervals using the distribution's real cumulativeProbability(x0,x1)
         * API. This is outside the already-covered round-trip/helper-bound families.
         */
        double mean = data.consumeInt(-5000, 5000) / 100.0;
        double sd = data.consumeInt(50, 3000) / 1000.0;
        boolean highSide = data.consumeBoolean();

        try {
            NormalDistributionImpl dist = new NormalDistributionImpl(mean, sd);

            /*
             * Build a probability from the concrete receiver's own helper summaries.
             * This deliberately steers the same real inverse-CDF bracketing path toward
             * values near the endpoint-root pattern without hand-building any function or
             * subclass: p = CDF(initial +/- 1), with the sign chosen so p lies on the
             * corresponding side of the mean.
             */
            double probeP = highSide ? 0.75 : 0.25;
            double initial = dist.getInitialDomain(probeP);
            double x = initial + (highSide ? 1.0 : -1.0);
            double p = dist.cumulativeProbability(x);

            if (Double.isNaN(p) || Double.isInfinite(p) || !(p > 1.0e-9 && p < 1.0 - 1.0e-9)) {
                return;
            }

            double q = dist.inverseCumulativeProbability(p);
            double mirror = 2.0 * mean - q;

            if (Double.isNaN(q) || Double.isInfinite(q) || Double.isNaN(mirror) || Double.isInfinite(mirror)) {
                return;
            }

            double left = Math.min(q, mirror);
            double right = Math.max(q, mirror);

            if (!(left < mean && mean < right)) {
                return;
            }

            double massLeft = dist.cumulativeProbability(left, mean);
            double massRight = dist.cumulativeProbability(mean, right);

            double intervalTolerance = 5.0e-8 + 5.0e-8 * Math.max(1.0, Math.max(Math.abs(massLeft), Math.abs(massRight)));
            if (Math.abs(massLeft - massRight) > intervalTolerance) {
                throw new RuntimeException("[oracle:normal-symmetric-interval-mass-around-inverse] metamorphic violation: mirrored interval probabilities around the normal mean disagree after inverse-CDF helper path input="
                        + p + " lhs=" + massLeft + " rhs=" + massRight
                        + " q=" + q + " mirror=" + mirror + " mean=" + mean + " sd=" + sd
                        + " initial=" + initial + " constructedX=" + x);
            }

            /*
             * Independent recomputation through a fresh, identically constructed receiver:
             * both real objects summarize the same distribution and the same mirrored
             * intervals, so their interval masses must agree. This is a consistency check
             * on reachable helper/output state rather than a hard-coded reference model.
             */
            NormalDistributionImpl fresh = new NormalDistributionImpl(mean, sd);
            double freshLeft = fresh.cumulativeProbability(left, mean);
            double freshRight = fresh.cumulativeProbability(mean, right);

            double freshTolerance = 5.0e-10 + 5.0e-10 * Math.max(1.0, Math.max(Math.abs(massLeft), Math.abs(freshLeft)));
            if (Math.abs(massLeft - freshLeft) > freshTolerance) {
                throw new RuntimeException("[oracle:normal-fresh-receiver-left-symmetric-interval-mass] consistency violation: fresh identical receiver disagrees on left mirrored interval mass after inverse-CDF path input="
                        + p + " lhs=" + massLeft + " rhs=" + freshLeft
                        + " left=" + left + " mean=" + mean + " q=" + q + " sd=" + sd);
            }

            freshTolerance = 5.0e-10 + 5.0e-10 * Math.max(1.0, Math.max(Math.abs(massRight), Math.abs(freshRight)));
            if (Math.abs(massRight - freshRight) > freshTolerance) {
                throw new RuntimeException("[oracle:normal-fresh-receiver-right-symmetric-interval-mass] consistency violation: fresh identical receiver disagrees on right mirrored interval mass after inverse-CDF path input="
                        + p + " lhs=" + massRight + " rhs=" + freshRight
                        + " right=" + right + " mean=" + mean + " q=" + q + " sd=" + sd);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         * Contract asserted: inverseCumulativeProbability(p) returns the quantile whose
         * cumulative probability is p. For the standard normal distribution,
         * p=0.9772498680518209 is CDF(2.0). This drives the real public
         * NormalDistribution API through NormalDistributionImpl and the production
         * AbstractContinuousDistribution inverse-CDF bracketing path.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-known-quantile-stateful-helper] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE / strategy (b): consistency cross-check on real helper quantities after
         * receiver state changes.
         *
         * Documented guarantees used:
         *  - NormalDistributionImpl is parameterized by mean and standard deviation; after
         *    setMean/setStandardDeviation, the receiver represents the distribution with
         *    those parameters.
         *  - inverseCumulativeProbability(p) returns a quantile q whose CDF is p.
         *  - getInitialDomain/getDomainLowerBound/getDomainUpperBound are the same real
         *    receiver's helper summaries for the inverse-CDF search, so a mutated receiver
         *    and a fresh receiver with the same final parameters must report the same
         *    summaries and the same inverse result.
         *
         * A throw-deleting or seed-special-casing patch can make the original public call
         * stop throwing while leaving cached or state-dependent helper values stale after
         * parameter mutation. These checks compare the mutated receiver against an
         * independently constructed real receiver, not against a hand-written model.
         */
        double initialMean = data.consumeInt(-10000, 10000) / 100.0;
        double initialSd = data.consumeInt(1, 10000) / 1000.0;
        double mutatedMean = data.consumeInt(-10000, 10000) / 100.0;
        double mutatedSd = data.consumeInt(1, 10000) / 1000.0;
        int side = data.consumeBoolean() ? 1 : -1;
        double z = side * (1.0 + data.consumeInt(0, 5000) / 1000.0);

        try {
            NormalDistributionImpl mutated = new NormalDistributionImpl(initialMean, initialSd);

            if (data.consumeBoolean()) {
                mutated.setMean(mutatedMean);
                mutated.setStandardDeviation(mutatedSd);
            } else {
                mutated.setStandardDeviation(mutatedSd);
                mutated.setMean(mutatedMean);
            }

            NormalDistributionImpl fresh = new NormalDistributionImpl(mutatedMean, mutatedSd);

            double x = mutatedMean + mutatedSd * z;
            double pFromMutated = mutated.cumulativeProbability(x);
            double pFromFresh = fresh.cumulativeProbability(x);

            if (!(pFromMutated > 1.0e-10 && pFromMutated < 1.0 - 1.0e-10)
                    || !(pFromFresh > 1.0e-10 && pFromFresh < 1.0 - 1.0e-10)
                    || Double.isNaN(pFromMutated) || Double.isNaN(pFromFresh)
                    || Double.isInfinite(pFromMutated) || Double.isInfinite(pFromFresh)) {
                return;
            }

            double cdfTolerance = 2.0e-12 + 2.0e-12 * Math.max(1.0, Math.max(Math.abs(pFromMutated), Math.abs(pFromFresh)));
            if (Math.abs(pFromMutated - pFromFresh) > cdfTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-cdf-parameter-consistency] consistency violation: mutated receiver CDF disagrees with fresh receiver using same final parameters input="
                        + x + " lhs=" + pFromMutated + " rhs=" + pFromFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd + " z=" + z);
            }

            double qMutated = mutated.inverseCumulativeProbability(pFromMutated);
            double qFresh = fresh.inverseCumulativeProbability(pFromMutated);

            double inverseTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(qMutated), Math.abs(qFresh)));
            if (Math.abs(qMutated - qFresh) > inverseTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-inverse-state-consistency] consistency violation: mutated receiver inverseCDF disagrees with fresh receiver using same final parameters input="
                        + pFromMutated + " lhs=" + qMutated + " rhs=" + qFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd + " x=" + x + " z=" + z);
            }

            double recoveryTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(qMutated), Math.abs(x)));
            if (Math.abs(qMutated - x) > recoveryTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-receiver-inverse-recovers-own-cdf] metamorphic violation: mutated receiver inverseCDF(CDF(x)) failed to recover constructed valid quantile input="
                        + pFromMutated + " lhs=" + qMutated + " rhs=" + x
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd + " z=" + z);
            }

            double initialMutated = mutated.getInitialDomain(pFromMutated);
            double initialFresh = fresh.getInitialDomain(pFromMutated);
            double lowerMutated = mutated.getDomainLowerBound(pFromMutated);
            double lowerFresh = fresh.getDomainLowerBound(pFromMutated);
            double upperMutated = mutated.getDomainUpperBound(pFromMutated);
            double upperFresh = fresh.getDomainUpperBound(pFromMutated);

            double helperTolerance = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(initialMutated), Math.abs(initialFresh)));
            if (Math.abs(initialMutated - initialFresh) > helperTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-initial-domain-state-consistency] consistency violation: mutated receiver getInitialDomain disagrees with fresh receiver using same final parameters input="
                        + pFromMutated + " lhs=" + initialMutated + " rhs=" + initialFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd);
            }

            helperTolerance = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(lowerMutated), Math.abs(lowerFresh)));
            if (Math.abs(lowerMutated - lowerFresh) > helperTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-lower-domain-state-consistency] consistency violation: mutated receiver getDomainLowerBound disagrees with fresh receiver using same final parameters input="
                        + pFromMutated + " lhs=" + lowerMutated + " rhs=" + lowerFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd);
            }

            helperTolerance = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(upperMutated), Math.abs(upperFresh)));
            if (Math.abs(upperMutated - upperFresh) > helperTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-upper-domain-state-consistency] consistency violation: mutated receiver getDomainUpperBound disagrees with fresh receiver using same final parameters input="
                        + pFromMutated + " lhs=" + upperMutated + " rhs=" + upperFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd);
            }

            if (Double.isNaN(initialMutated) || Double.isNaN(lowerMutated) || Double.isNaN(upperMutated)
                    || initialMutated < lowerMutated || initialMutated > upperMutated) {
                throw new RuntimeException("[oracle:normal-mutated-helper-initial-within-mutated-bounds] consistency violation: mutated receiver initial inverse-CDF search point outside its own stated bounds input="
                        + pFromMutated + " initial=" + initialMutated + " lower=" + lowerMutated + " upper=" + upperMutated
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }
</xref>

Function `bracket`:
<signature>
public static double[] bracket(UnivariateRealFunction function, double initial, double lowerBound, double upperBound, int maximumIterations) throws ConvergenceException, FunctionEvaluationException
</signature>
<code>
    public static double[] bracket(UnivariateRealFunction function,
            double initial, double lowerBound, double upperBound, 
            int maximumIterations) throws ConvergenceException, 
            FunctionEvaluationException {
        
        if (function == null) {
            throw MathRuntimeException.createIllegalArgumentException("function is null");
        }
        if (maximumIterations <= 0)  {
            throw MathRuntimeException.createIllegalArgumentException(
                  "bad value for maximum iterations number: {0}", maximumIterations);
        }
        if (initial < lowerBound || initial > upperBound || lowerBound >= upperBound) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "invalid bracketing parameters:  lower bound={0},  initial={1}, upper bound={2}",
                  lowerBound, initial, upperBound);
        }
        double a = initial;
        double b = initial;
        double fa;
        double fb;
        int numIterations = 0 ;
    
        do {
            a = Math.max(a - 1.0, lowerBound);
            b = Math.min(b + 1.0, upperBound);
            fa = function.value(a);
            
            fb = function.value(b);
            numIterations++ ;
        } while ((fa * fb > 0.0) && (numIterations < maximumIterations) && 
                ((a > lowerBound) || (b < upperBound)));
   
        if (fa * fb >= 0.0 ) {
            throw new ConvergenceException(
                      "number of iterations={0}, maximum iterations={1}, " +
                      "initial={2}, lower bound={3}, upper bound={4}, final a value={5}, " +
                      "final b value={6}, f(a)={7}, f(b)={8}",
                      numIterations, maximumIterations, initial,
                      lowerBound, upperBound, a, b, fa, fb);
        }
        
        return new double[]{a, b};
    }
</code>

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `NormalDistribution`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: org.apache.commons.math.MathException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `inverseCumulativeProbability`, `inverseCumulativeProbability`, `bracket` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself: for each constraint the documentation or the shown code places on an argument or on the receiver, establish it in the harness BEFORE the call rather than hoping the fuzzer satisfies it. For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: org.apache.commons.math.MathException
message: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0
thrown_at: org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability(AbstractContinuousDistribution.java:104)
</ground_truth_crash>
<failing_test class="org.apache.commons.math.distribution.NormalDistributionTest" method="testMath280">
    public void testMath280() throws MathException {
        NormalDistribution normal = new NormalDistributionImpl(0,1);
        double result = normal.inverseCumulativeProbability(0.9772498680518209);
        assertEquals(2.0, result, 1.0e-12);
    }
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.math.distribution.NormalDistributionTest::testMath280
org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.
The test method depends on the following from its test class — setUp, helper methods, constants, fixture files. Replicate this environment EXACTLY (register the same files, wire the same providers, use the same constants); do NOT improvise setup the test performs differently, and DROP any check whose setup you cannot replicate:
<test_support class="org.apache.commons.math.distribution.NormalDistributionTest">
// --- setUp() (test setup) ---
    @Override
    protected void setUp() throws Exception {
        super.setUp();
        setTolerance(1E-6);
    }
</test_support>

DOCUMENTED PRECONDITIONS / REJECTION CONTRACT of the touched method(s), from their javadoc. An input violating an @param constraint is INVALID — a documented @throws on it is CORRECT behaviour, never a finding. Build inputs that satisfy these constraints BY CONSTRUCTION (order/clamp/force them valid before the call) and assert only on those:
  - @param p the desired probability
  - @throws MathException if the inverse cumulative probability can not be
  - @throws IllegalArgumentException if <code>p</code> is not a valid
  - @param mean mean for this distribution
  - @param sd standard deviation for this distribution
  - @param mean for this distribution
  - @throws IllegalArgumentExcep
  - @param f the function.
  - @param x0 the lower bound for the interval.
  - @param x1 the upper bound for the interval.
  - @throws ConvergenceException if the iteration count was exceeded
  - @throws FunctionEvaluationException if an error occurs evaluating
  - @throws IllegalArgumentException if f is null or the endpoints do not
  - @param f the function
  - @param x0 the lower bound for the interval
  - @param x1 the upper bound for the interval
  - @param absoluteAccuracy the accuracy to be used by the solver
  - @throws ConvergenceException if the iteration count is exceeded
  - ... (further documented constraints elided)
REJECTION ORACLES — RE-PROBE AFTER EVERY STATE CHANGE. When you assert a documented rejection (asking for something absent, invalid or out of range MUST throw), run that probe again AFTER every call that changes the receiver's state — installing, registering, adding, removing, clearing — not once on the freshly built object. Mutate, then probe; mutate again, then probe again, asserting the SAME documented outcome each time. A correct rejection depends only on the probe itself being absent or invalid, never on unrelated receiver state, so it must hold in every state the object passes through; a patch that makes the rejection conditional on the container's contents, its size, or which slots are occupied diverges ONLY in the mutated states, so a probe placed before the mutations is silent on the buggy and the patched build alike. Draw WHICH slot/key/index each mutation targets, and HOW MANY mutations happen, from the FuzzedDataProvider — never from literals: fixed targets rebuild one shape every iteration, and the states where such a patch misbehaves (a gap between filled slots, an emptied container, a larger one) are never reached.

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- MathRuntimeException.createIllegalArgumentException(String, double, float, float)
- UnivariateRealFunction.<init>
- AbstractContinuousDistribution.getDomainLowerBound
- AbstractContinuousDistribution.getDomainUpperBound
- AbstractContinuousDistribution.getInitialDomain
- UnivariateRealSolverUtils.bracket
- UnivariateRealFunction.value
- MathException.<init>
- UnivariateRealSolverUtils.solve
- AbstractIntegerDistribution.cumulativeProbability
- MathRuntimeException.createIllegalArgumentException(String)
- MathRuntimeException.createIllegalArgumentException(String, int)
- ConvergenceException.<init>
- MathRuntimeException.buildMessage
</root_cause_reachable>
Already covered by earlier harnesses — target something different:
Functions covered:
- org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils.bracket
- org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability
- org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput
- org.apache.commons.math.distribution.NormalDistributionImpl.inverseCumulativeProbability
Crashes already found:
- java.lang.RuntimeException@org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput
If the crash you plan to reproduce has the SAME signature as one already listed above, this harness must instead win through a post-condition / metamorphic assertion (see the MANDATORY check below) — re-triggering an already-found signature adds no new evidence, and a campaign of identical crash reproducers is blind to patches that merely delete the throw.
Uncovered functions to steer toward:
- MathRuntimeException.createIllegalArgumentException(String, double, float, float)
- UnivariateRealFunction.<init>
- AbstractContinuousDistribution.getDomainLowerBound
- AbstractContinuousDistribution.getDomainUpperBound
- AbstractContinuousDistribution.getInitialDomain
- UnivariateRealSolverUtils.bracket
- UnivariateRealFunction.value
- MathException.<init>
- UnivariateRealSolverUtils.solve
- AbstractIntegerDistribution.cumulativeProbability
- MathRuntimeException.createIllegalArgumentException(String)
- MathRuntimeException.createIllegalArgumentException(String, int)
- ConvergenceException.<init>
- MathRuntimeException.buildMessage
Check FAMILIES already covered by accepted harnesses: {binomial-identical-receiver-inverse, binomial-interval-recomposition, binomial-inverse-cdf-lower-bound, binomial-inverse-minimality, binomial-inverse-support-bounds, normal-affine-inverse-consistency, normal-anchor-discrete-sibling, normal-anchor-known-quantile-standardization, normal-anchor-math, normal-anchor-roundtrip, normal-fuzzed-inverse-roundtrip, normal-fuzzed-known-source-quantile, normal-helper-initial-within-bounds, normal-identical-initial-helper, normal-identical-inverse-helper-path, normal-identical-lower-helper, normal-identical-upper-helper, normal-inverse-output-mirror-cdf-complement, normal-inverse-output-standardized-cdf-consistency, normal-recovered-z-cdf-recomposition}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): java.lang.RuntimeException@org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (a) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a later step absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. The shape of such a check is given under CONSISTENCY CHECKS below; pick the quantity from the API in front of you. Use a tolerance for floating-point estimates, so a CORRECT implementation never fires.

GUARDRAIL (all options): only assert a property that holds for EVERY correct implementation. If you cannot state one, exercise the path WITHOUT asserting — an assertion you can't justify false-positives on a correct patch.
CONSISTENCY CHECKS (these directly support strategy (b) — a summary a defect can leave wrong while the top-level output is masked). Identify from the API IN FRONT OF YOU which exposed values can be cross-checked against an independent computation — a reported aggregate vs a recomputation from the object's own output, a value vs the object's own stated bounds — and for at least one, throw on a mismatch beyond tolerance. These are SOUND (a summary must match the data it summarises), so they will not fire on a correct implementation.
WHAT DOES NOT COUNT: asserting the reported value is finite, non-NaN, non-null, or that no exception was thrown is NOT a consistency check — every wrong-but-finite value passes those, so they can never catch this class of bug. A valid check COMPARES the reported value against a second, independently obtained quantity: the object's own stated bounds, or a recomputation from the object's own output.
SHAPE OF A VALID CHECK (a schema — instantiate every <placeholder> with real calls from the API above):

    var reported = <the value the object claims>;
    var independent = <the SAME quantity obtained a second, independent way>;
    if (<reported disagrees with independent beyond a generous tolerance>)
        throw new com.code_intelligence.jazzer.api.FuzzerSecurityIssueLow("[oracle:<short-id>] consistency violation: " + <both values>);

Ways to obtain the independent value — each sound for ANY correct implementation of ANY library:
  1. LIMITS THE OBJECT ITSELF STATES: a summary of data must lie within that data's own reported extremes (lower/upper, min/max, first/last, 0..capacity).
  2. RECOMPUTATION FROM THE OBJECT'S OWN OUTPUT: aggregate many values/elements the same object produces and compare the aggregate to the reported summary.
  3. A SECOND, IDENTICALLY-CONSTRUCTED OBJECT (or a fresh recomputation of a cached value): both must report the same thing.

Use enough items and a generous tolerance (a few percent, or several standard errors) so noise on a CORRECT implementation never fires; a genuinely wrong value is typically off by far more than any sane tolerance.

POST-CONDITION / METAMORPHIC CHECK (MANDATORY — catches wrong-output bugs that never throw):
ASSUME THE ADVERSARY. The patch under analysis may 'fix' the bug by simply (a) deleting the throw / bookkeeping statement, (b) adding a guard that makes the crashing branch unreachable (and with it the branch's intended behaviour), or (c) replacing the failing operation with one that silently does the wrong thing. In all three worlds NO exception ever fires and a crash-only harness passes the patch. Therefore, in addition to reproducing the ground-truth failure, your harness MUST assert at least ONE observable post-condition from the documented contract of the patched method that such a patch would violate: read the method's documentation and the body shown above, find what the call is documented to leave true about its result or about the receiver's state (an ordering, a size or count, a flag, the returned value), and check that it is true after the call. State in a comment WHICH contract guarantee you assert and WHY a throw-deleting patch would break it. A harness that only reproduces the crash is incomplete.

Prefer a post-condition you can read directly off the API after the call. Where none is observable, use ONE metamorphic relation — a relation between two related calls of the target that must hold for ANY correct implementation: compute both sides from REAL library calls on the fuzzed input, and throw if they disagree.
- Round-trip / inverse: f(g(x)) == x, where the API documents g as the inverse of f.
- Idempotence: f(f(x)) == f(x), where the API documents f as producing a canonical or normalised form.
- Equivalent inputs: two inputs the documentation says are treated alike must map to the same result.
- Composition / split: where the documentation defines f on a combined input in terms of f on its parts, the two must agree.
- Oracle from the input itself: when the fuzzed input is CONSTRUCTED from a known value, the result must recover that value.
Which of these applies, and to which calls, is for you to work out from the API in front of you: the shapes above are schemas, not suggestions that this particular code has such a pair.

HYGIENE RULES — violating these fires on CORRECT patches (a false positive, the worst outcome):
- If EITHER side of a relation, or the call preceding a post-condition read, throws anything at all, the check does not apply to that input: catch it, skip the check, return normally. NEVER convert a caught exception into a violation — an exception is a rejection, not a wrong answer.
- Before asserting a relation or post-condition, cite in a comment the documented guarantee (javadoc sentence, class contract, or invariant visible in the code shown above) that makes it hold for EVERY correct implementation, including edge cases: null elements, empty inputs, duplicates, no-solution inputs. If you cannot cite one, do not assert it.
- FENCE DEGENERATE INPUTS: construct the inputs you assert on to be non-degenerate BY CONSTRUCTION — non-empty, non-blank, at least one element where elements are iterated. Contracts are routinely silent about the empty/blank case (a correct implementation may legitimately do nothing there), so a relation whose ONLY violations occur on degenerate inputs is testing unspecified behaviour and will be rejected in review. Assert on the degenerate case ONLY when the documented contract explicitly covers it — and cite that sentence.
- FENCE EXTREME MAGNITUDES the same way: keep the numeric values you assert on inside the range the documented contract covers, by construction. Near the limits of the numeric type a CORRECT implementation's arithmetic legitimately overflows or loses precision, so an assertion whose only violations occur at such magnitudes accuses correct code. A contract that really is broken is broken at ordinary magnitudes too.
- CONDITIONAL SIDE EFFECTS ARE NOT UNCONDITIONAL. If the method performs an observable side effect (adds to a collection, increments a counter, populates a cache, sets a field) only INSIDE guards — nested `if`s on collaborator or field state, not just on the input — you may assert that side effect happened ONLY after your harness has established EVERY one of those guard conditions. A correct implementation legitimately does nothing when any guard is unmet, so 'the effect always happens after the call' is unsound and fires on correct patches. Read the shown method body: satisfy each guard on the path to the effect, or do not assert the effect.
- Use only real library calls for BOTH sides (no hand-rolled reference implementation).
- On violation, `throw new RuntimeException("[oracle:<short-id>] metamorphic violation: <which relation> input=<...> lhs=<...> rhs=<...>")` with the concrete values, so a reviewer can replay the disagreement. The [oracle:<short-id>] prefix is MANDATORY (checked mechanically) — an un-named alarm is invisible to the per-check acceptance machinery. Jazzer reports the throw as a finding, the same as a crash.

Use ONLY these FuzzedDataProvider methods (no invented overloads):

    int     consumeInt()                    // any int
    int     consumeInt(int min, int max)    // inclusive
    byte    consumeByte()
    boolean consumeBoolean()
    String  consumeString(int maxLength)    // ONE arg
    String  consumeAsciiString(int maxLength)
    String  consumeRemainingAsString()
    byte[]  consumeBytes(int maxLength)
    byte[]  consumeRemainingAsBytes()
    int     remainingBytes()


Complete the skeleton below. Fill in ONLY the `// >>> YOUR CODE HERE <<<` region. Do NOT change the package, import, class name, or entrypoint. Do NOT add a `main` method. Add extra imports only if javac requires them, directly below the existing import.
<skeleton>
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~11,339 chars)</summary>

```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         * The inverse CDF contract requires inverseCumulativeProbability(p) to return
         * the quantile whose CDF is p. For N(0,1), p=0.9772498680518209 is CDF(2).
         * On the buggy build this reaches the real production path
         * NormalDistributionImpl -> AbstractContinuousDistribution.inverseCumulativeProbability
         * -> UnivariateRealSolverUtils.bracket and throws MathException because an
         * endpoint root f(b)==0 is rejected.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-math280-exact-quantile] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE / strategy (a): drive a different real reachable implementation:
         * ChiSquaredDistributionImpl uses AbstractContinuousDistribution's inverse-CDF
         * search with its own getDomainLowerBound/getDomainUpperBound/getInitialDomain
         * helper implementations. We construct ordinary positive degrees of freedom and
         * choose finite interior probabilities, so the inverse-CDF call is valid by
         * construction.
         *
         * Mandatory post-condition / independent oracle:
         * AbstractDistribution documents interval probability as
         * cumulativeProbability(x0, x1) == CDF(x1) - CDF(x0). For any split point m in
         * [x0,x1], the probability of the whole interval must equal the sum of the two
         * sub-interval probabilities. This checks a different observable from the already
         * covered normal/binomial inverse-output families, and a throw-deleting or
         * endpoint-special-casing patch that returns a wrong chi-square quantile can make
         * this helper-derived interval decomposition disagree.
         */
        double degreesOfFreedom = data.consumeInt(1, 20000) / 100.0;
        double baseProbability = data.consumeInt(1, 999999) / 1000000.0;
        double splitFraction = data.consumeInt(10, 990) / 1000.0;

        try {
            ChiSquaredDistributionImpl chi = new ChiSquaredDistributionImpl(degreesOfFreedom);
            ChiSquaredDistributionImpl twin = new ChiSquaredDistributionImpl(degreesOfFreedom);

            double helperInitial = chi.getInitialDomain(baseProbability);
            double helperLower = chi.getDomainLowerBound(baseProbability);
            double helperUpper = chi.getDomainUpperBound(baseProbability);

            if (Double.isNaN(helperInitial) || Double.isNaN(helperLower) || Double.isNaN(helperUpper)
                    || Double.isInfinite(helperInitial) || helperInitial < helperLower || helperInitial > helperUpper) {
                return;
            }

            double constructedX = helperInitial;
            if (baseProbability < 0.5) {
                constructedX = Math.max(helperLower, helperInitial * splitFraction);
            } else {
                constructedX = helperInitial + splitFraction * Math.max(1.0, degreesOfFreedom);
            }

            if (!(constructedX > 0.0) || Double.isNaN(constructedX) || Double.isInfinite(constructedX)) {
                return;
            }

            double p = chi.cumulativeProbability(constructedX);
            if (Double.isNaN(p) || Double.isInfinite(p) || !(p > 1.0e-9 && p < 1.0 - 1.0e-9)) {
                return;
            }

            double q = chi.inverseCumulativeProbability(p);
            if (Double.isNaN(q) || Double.isInfinite(q) || !(q >= 0.0)) {
                return;
            }

            double roundTrip = chi.cumulativeProbability(q);
            if (Math.abs(roundTrip - p) > 2.0e-6) {
                throw new RuntimeException("[oracle:chisquare-inverse-cdf-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees for real ChiSquaredDistributionImpl input="
                        + p + " lhs=" + roundTrip + " rhs=" + p + " q=" + q
                        + " df=" + degreesOfFreedom + " constructedX=" + constructedX);
            }

            double qTwin = twin.inverseCumulativeProbability(p);
            double twinTolerance = 2.0e-6 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(qTwin)));
            if (Math.abs(q - qTwin) > twinTolerance) {
                throw new RuntimeException("[oracle:chisquare-identical-receiver-inverse] consistency violation: identically constructed ChiSquaredDistributionImpl receivers disagree on inverseCDF input="
                        + p + " lhs=" + q + " rhs=" + qTwin + " df=" + degreesOfFreedom);
            }

            double left = Math.min(constructedX, q);
            double right = Math.max(constructedX, q);
            if (right <= left) {
                right = left + Math.max(1.0e-4, 1.0e-4 * Math.max(1.0, left));
            }
            double middle = left + splitFraction * (right - left);

            if (!(left >= 0.0) || !(left < middle) || !(middle < right)
                    || Double.isNaN(left) || Double.isNaN(middle) || Double.isNaN(right)
                    || Double.isInfinite(left) || Double.isInfinite(middle) || Double.isInfinite(right)) {
                return;
            }

            double whole = chi.cumulativeProbability(left, right);
            double partA = chi.cumulativeProbability(left, middle);
            double partB = chi.cumulativeProbability(middle, right);
            double recomposed = partA + partB;
            double intervalTolerance = 5.0e-8 + 5.0e-8 * Math.max(1.0, Math.max(Math.abs(whole), Math.abs(recomposed)));
            if (Math.abs(whole - recomposed) > intervalTolerance) {
                throw new RuntimeException("[oracle:chisquare-split-interval-recomposition] consistency violation: interval probability is not additive across a split after chi-square inverse-CDF path input="
                        + p + " lhs=" + whole + " rhs=" + recomposed
                        + " partA=" + partA + " partB=" + partB
                        + " left=" + left + " middle=" + middle + " right=" + right
                        + " q=" + q + " df=" + degreesOfFreedom);
            }

            double cdfRight = chi.cumulativeProbability(right);
            double cdfLeft = chi.cumulativeProbability(left);
            double byDifference = cdfRight - cdfLeft;
            double differenceTolerance = 5.0e-8 + 5.0e-8 * Math.max(1.0, Math.max(Math.abs(whole), Math.abs(byDifference)));
            if (Math.abs(whole - byDifference) > differenceTolerance) {
                throw new RuntimeException("[oracle:chisquare-interval-cdf-difference] consistency violation: interval probability disagrees with endpoint CDF difference after chi-square inverse-CDF path input="
                        + p + " lhs=" + whole + " rhs=" + byDifference
                        + " cdfLeft=" + cdfLeft + " cdfRight=" + cdfRight
                        + " left=" + left + " right=" + right + " q=" + q
                        + " df=" + degreesOfFreedom);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }

    private static boolean isOracle(Throwable t) {
        String message = t.getMessage();
        return message != null && message.startsWith("[oracle:");
    }

    private static boolean isRootCause(Throwable t) {
        boolean matchingThrowable = t instanceof org.apache.commons.math.MathException
                || t instanceof org.apache.commons.math.ConvergenceException;
        Throwable cause = t.getCause();
        while (!matchingThrowable && cause != null) {
            matchingThrowable = cause instanceof org.apache.commons.math.MathException
                    || cause instanceof org.apache.commons.math.ConvergenceException;
            cause = cause.getCause();
        }
        if (!matchingThrowable) {
            return false;
        }

        Throwable cur = t;
        while (cur != null) {
            StackTraceElement[] stack = cur.getStackTrace();
            for (int i = 0; i < stack.length; i++) {
                String cls = stack[i].getClassName();
                String method = stack[i].getMethodName();
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution".equals(cls)
                        && ("inverseCumulativeProbability".equals(method)
                        || "getDomainLowerBound".equals(method)
                        || "getDomainUpperBound".equals(method)
                        || "getInitialDomain".equals(method)))
                        || ("org.apache.commons.math.distribution.NormalDistributionImpl".equals(cls)
                        && "inverseCumulativeProbability".equals(method))
                        || ("org.apache.commons.math.distribution.ChiSquaredDistributionImpl".equals(cls)
                        && ("inverseCumulativeProbability".equals(method)
                        || "getDomainLowerBound".equals(method)
                        || "getDomainUpperBound".equals(method)
                        || "getInitialDomain".equals(method)))
                        || ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils".equals(cls)
                        && ("bracket".equals(method) || "solve".equals(method)))
                        || ("org.apache.commons.math.analysis.UnivariateRealFunction".equals(cls)
                        && ("value".equals(method) || "<init>".equals(method)))
                        || ("org.apache.commons.math.MathException".equals(cls) && "<init>".equals(method))
                        || ("org.apache.commons.math.ConvergenceException".equals(cls) && "<init>".equals(method))
                        || ("org.apache.commons.math.MathRuntimeException".equals(cls)
                        && ("createIllegalArgumentException".equals(method) || "buildMessage".equals(method)))) {
                    return true;
                }
            }
            cur = cur.getCause();
        }
        return false;
    }
}
```

</details>

---
## [11] ⚙️ harness-attempt · `attempt_004`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.RuntimeException: org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upp…

---
## [12] 🧠 LLM call — **harness generation** — model `gpt-5.5`
<details><summary>▸ Prompt (2 message(s), ~74,258 chars, 1 new)</summary>

- *[system] message: identical to step [4] — not reprinted*
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.math.distribution` (`package org.apache.commons.math.distribution;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Math_85_buggy`. A patch for the bug shown below is under analysis, but its diff is deliberately NOT shown to you. The functions listed are the ones the bug's failing test implicates (where it throws, or what it calls). Wherever these instructions say "the patched method(s)", "the patched code" or "the patched line", read: these target functions and the fault the failing test exposes in them. Your harness must call those functions so that behaviour is reachable from the fuzz entrypoint.

Patch under analysis: (diff withheld — work from the failing test and the target functions below)

Available imports from the modified file (copy exactly when you need these types):
<source_imports>
import java.io.Serializable;
import org.apache.commons.math.ConvergenceException;
import org.apache.commons.math.FunctionEvaluationException;
import org.apache.commons.math.MathException;
import org.apache.commons.math.MathRuntimeException;
import org.apache.commons.math.analysis.UnivariateRealFunction;
import org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils;
import org.apache.commons.math.MaxIterationsExceededException;
import org.apache.commons.math.special.Erf;
</source_imports>

Function `inverseCumulativeProbability`:
<signature>
public double inverseCumulativeProbability(double p) throws MathException
</signature>
<code>
    public double inverseCumulativeProbability(final double p)
        throws MathException {
        if (p < 0.0 || p > 1.0) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "{0} out of [{1}, {2}] range", p, 0.0, 1.0);
        }

        // by default, do simple root finding using bracketing and default solver.
        // subclasses can override if there is a better method.
        UnivariateRealFunction rootFindingFunction =
            new UnivariateRealFunction() {
            public double value(double x) throws FunctionEvaluationException {
                try {
                    return cumulativeProbability(x) - p;
                } catch (MathException ex) {
                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());
                }
            }
        };
              
        // Try to bracket root, test domain endoints if this fails     
        double lowerBound = getDomainLowerBound(p);
        double upperBound = getDomainUpperBound(p);
        double[] bracket = null;
        try {
            bracket = UnivariateRealSolverUtils.bracket(
                    rootFindingFunction, getInitialDomain(p),
                    lowerBound, upperBound);
        }  catch (ConvergenceException ex) {
            /* 
             * Check domain endpoints to see if one gives value that is within
             * the default solver's defaultAbsoluteAccuracy of 0 (will be the
             * case if density has bounded support and p is 0 or 1).
             * 
             * TODO: expose the default solver, defaultAbsoluteAccuracy as
             * a constant.
             */ 
            if (Math.abs(rootFindingFunction.value(lowerBound)) < 1E-6) {
                return lowerBound;
            }
            if (Math.abs(rootFindingFunction.value(upperBound)) < 1E-6) {
                return upperBound;
            }     
            // Failed bracket convergence was not because of corner solution
            throw new MathException(ex);
        }

        // find root
        double root = UnivariateRealSolverUtils.solve(rootFindingFunction,
                bracket[0],bracket[1]);
        return root;
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
@Override
    public double inverseCumulativeProbability(double p) throws MathException {
        if (p == 0) {
            return 0;
        } else if (p == 1) {
            return 1;
        } else {
            return super.inverseCumulativeProbability(p);
        }
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p)
        throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
        throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return 0d;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
<xref>
@Override
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return Double.NEGATIVE_INFINITY;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</xref>
Methods called by `inverseCumulativeProbability` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="cumulativeProbability" from="AbstractIntegerDistribution.java" abstract="true">
<signature>
abstract public double cumulativeProbability(int x) throws MathException
</signature>
<contract>
    abstract public double cumulativeProbability(int x) throws MathException;
</contract>
<implementation in="AbstractDistribution.java">
    public double cumulativeProbability(double x0, double x1)
        throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        return cumulativeProbability(x1) - cumulativeProbability(x0);
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(double x) throws MathException {
        return cumulativeProbability((int) Math.floor(x));  
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(double x0, double x1)
        throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        if (Math.floor(x0) < x0) {
            return cumulativeProbability(((int) Math.floor(x0)) + 1,
               (int) Math.floor(x1)); // don't want to count mass below x0
        } else { // x0 is mathematical integer, so use as is
            return cumulativeProbability((int) Math.floor(x0),
                (int) Math.floor(x1)); 
        }
    }
</implementation>
<implementation in="AbstractIntegerDistribution.java">
    public double cumulativeProbability(int x0, int x1) throws MathException {
        if (x0 > x1) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "lower endpoint ({0}) must be less than or equal to upper endpoint ({1})",
                  x0, x1);
        }
        return cumulativeProbability(x1) - cumulativeProbability(x0 - 1);
    }
</implementation>
</callee>
<callee name="getDomainLowerBound" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getDomainLowerBound(double p)
</signature>
<contract>
    protected abstract double getDomainLowerBound(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        return 0;
    }
</implementation>
<implementation in="BinomialDistributionImpl.java">
    protected int getDomainLowerBound(double p) {
        return -1;
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        double ret;

        if (p < .5) {
            ret = -Double.MAX_VALUE;
        } else {
            ret = getMedian();
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getDomainLowerBound(double p) {
        return Double.MIN_VALUE * getGamma().getBeta();
    }
</implementation>
</callee>
<callee name="getDomainUpperBound" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getDomainUpperBound(double p)
</signature>
<contract>
    protected abstract double getDomainUpperBound(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        return 1;
    }
</implementation>
<implementation in="BinomialDistributionImpl.java">
    protected int getDomainUpperBound(double p) {
        return getNumberOfTrials();
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        double ret;

        if (p < .5) {
            ret = getMedian();
        } else {
            ret = Double.MAX_VALUE;
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getDomainUpperBound(double p) {
        // NOTE: chi squared is skewed to the left
        // NOTE: therefore, P(X < &mu;) > .5

        double ret;

        if (p < .5) {
            // use mean
            ret = getDegreesOfFreedom();
        } else {
            // use max
            ret = Double.MAX_VALUE;
        }
        
        return ret;
    }
</implementation>
</callee>
<callee name="getInitialDomain" from="AbstractContinuousDistribution.java" abstract="true">
<signature>
abstract protected double getInitialDomain(double p)
</signature>
<contract>
    protected abstract double getInitialDomain(double p);
</contract>
<implementation in="BetaDistributionImpl.java">
    protected double getInitialDomain(double p) {
        return p;
    }
</implementation>
<implementation in="CauchyDistributionImpl.java">
    protected double getInitialDomain(double p) {
        double ret;

        if (p < .5) {
            ret = getMedian() - getScale();
        } else if (p > .5) {
            ret = getMedian() + getScale();
        } else {
            ret = getMedian();
        }
        
        return ret;
    }
</implementation>
<implementation in="ChiSquaredDistributionImpl.java">
    protected double getInitialDomain(double p) {
        // NOTE: chi squared is skewed to the left
        // NOTE: therefore, P(X < &mu;) > .5
        
        double ret;

        if (p < .5) {
            // use 1/2 mean
            ret = getDegreesOfFreedom() * .5;
        } else {
            // use mean
            ret = getDegreesOfFreedom();
        }
        
        return ret;
    }
</implementation>
<implementation in="ExponentialDistributionImpl.java">
    protected double getInitialDomain(double p) {
        // TODO: try to improve on this estimate
        // TODO: what should really happen here is not derive from AbstractContinuousDistribution
        // TODO: because the inverse cumulative distribution is simple.
        // Exponential is skewed to the left, therefore, P(X < &mu;) > .5
        if (p < .5) {
            // use 1/2 mean
            return getMean() * .5;
        } else {
            // use mean
            return getMean();
        }
    }
</implementation>
</callee>
<callee name="value" from="AbstractContinuousDistribution.java">
<signature>
public double value(double x) throws FunctionEvaluationException
</signature>
<code>
            public double value(double x) throws FunctionEvaluationException {
                try {
                    return cumulativeProbability(x) - p;
                } catch (MathException ex) {
                    throw new FunctionEvaluationException(ex, x, ex.getPattern(), ex.getArguments());
                }
            }
</code>
</callee>

Function `inverseCumulativeProbability`:
<signature>
public double inverseCumulativeProbability(double p) throws MathException
</signature>
<code>
    public double inverseCumulativeProbability(final double p) 
    throws MathException {
        if (p == 0) {
            return Double.NEGATIVE_INFINITY;
        }
        if (p == 1) {
            return Double.POSITIVE_INFINITY;
        }
        return super.inverseCumulativeProbability(p);
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         *
         * Contract asserted by the failing test and by inverseCumulativeProbability:
         * the returned quantile q must satisfy CDF(q) ~= p. For the standard normal
         * distribution, p=0.9772498680518209 is CDF(2.0). This drives the real public
         * NormalDistribution API through NormalDistributionImpl and the production
         * AbstractContinuousDistribution inverse-CDF bracketing path. On the buggy build,
         * UnivariateRealSolverUtils.bracket rejects the endpoint root f(b)==0 and the
         * call throws MathException from AbstractContinuousDistribution.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-math280] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
            double pAgain = normal.cumulativeProbability(q);
            if (Math.abs(pAgain - 0.9772498680518209) > 1.0e-10) {
                throw new RuntimeException("[oracle:normal-anchor-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees input=0.9772498680518209 lhs=" + pAgain + " rhs=0.9772498680518209 q=" + q);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE, strategy (b): consistency cross-check on masked helper quantities.
         *
         * Documented guarantee asserted: inverseCumulativeProbability(p) returns a
         * quantile q whose cumulative probability is p. We build p from this same real
         * distribution's CDF at an ordinary finite x, so a correct implementation is
         * obliged to accept p and recover x within numerical tolerance. A throw-deleting
         * patch could hide the original ConvergenceException while returning a wrong
         * quantile.
         *
         * Helper consistency asserted: getInitialDomain/getDomainLowerBound/
         * getDomainUpperBound are the real inverse-CDF search summaries used by
         * AbstractContinuousDistribution. For two independently constructed
         * NormalDistributionImpl receivers with identical parameters, these summaries
         * and the inverse-CDF result must agree. This compares real library outputs
         * against a second real receiver, not against a hand-built model.
         */
        double mean = data.consumeInt(-10000, 10000) / 100.0;
        double sd = data.consumeInt(1, 10000) / 1000.0;
        int sign = data.consumeBoolean() ? 1 : -1;
        double z = sign * (0.25 + data.consumeInt(0, 5750) / 1000.0);

        try {
            NormalDistributionImpl dist = new NormalDistributionImpl(mean, sd);
            NormalDistributionImpl same = new NormalDistributionImpl(mean, sd);
            NormalDistributionImpl standard = new NormalDistributionImpl(0.0, 1.0);

            double x = mean + sd * z;
            double p = dist.cumulativeProbability(x);

            if (Double.isNaN(p) || Double.isInfinite(p) || !(p > 1.0e-10 && p < 1.0 - 1.0e-10)) {
                return;
            }

            double q = dist.inverseCumulativeProbability(p);
            double roundTrip = dist.cumulativeProbability(q);

            if (Math.abs(roundTrip - p) > 5.0e-7) {
                throw new RuntimeException("[oracle:normal-fuzzed-inverse-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees input="
                        + p + " lhs=" + roundTrip + " rhs=" + p + " q=" + q + " mean=" + mean + " sd=" + sd + " z=" + z);
            }

            double recoveryTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(x)));
            if (Math.abs(q - x) > recoveryTolerance) {
                throw new RuntimeException("[oracle:normal-fuzzed-known-source-quantile] metamorphic violation: inverseCDF(CDF(x)) did not recover constructed valid quantile input="
                        + p + " lhs=" + q + " rhs=" + x + " mean=" + mean + " sd=" + sd + " z=" + z);
            }

            /*
             * Metamorphic relation for any correct normal implementation: changing
             * location and scale is affine, so inv_N(mean,sd)(p) must equal
             * mean + sd * inv_N(0,1)(p). Both sides are computed through the real
             * library inverse-CDF entry point.
             */
            double standardQ = standard.inverseCumulativeProbability(p);
            double affineExpected = mean + sd * standardQ;
            double affineTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(affineExpected)));
            if (Math.abs(q - affineExpected) > affineTolerance) {
                throw new RuntimeException("[oracle:normal-affine-inverse-consistency] metamorphic violation: normal inverseCDF is not affine under location/scale transformation input="
                        + p + " lhs=" + q + " rhs=" + affineExpected + " standardQuantile=" + standardQ + " mean=" + mean + " sd=" + sd);
            }

            double initial = dist.getInitialDomain(p);
            double lower = dist.getDomainLowerBound(p);
            double upper = dist.getDomainUpperBound(p);

            if (Double.isNaN(initial) || Double.isNaN(lower) || Double.isNaN(upper) || initial < lower || initial > upper) {
                throw new RuntimeException("[oracle:normal-helper-initial-within-bounds] consistency violation: inverse-CDF initial search point outside stated domain input="
                        + p + " initial=" + initial + " lower=" + lower + " upper=" + upper + " mean=" + mean + " sd=" + sd);
            }

            double sameInitial = same.getInitialDomain(p);
            double sameLower = same.getDomainLowerBound(p);
            double sameUpper = same.getDomainUpperBound(p);

            double tol = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(initial), Math.abs(sameInitial)));
            if (Math.abs(initial - sameInitial) > tol) {
                throw new RuntimeException("[oracle:normal-identical-initial-helper] consistency violation: identically constructed normal distributions disagree on getInitialDomain input="
                        + p + " lhs=" + initial + " rhs=" + sameInitial + " mean=" + mean + " sd=" + sd);
            }

            tol = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(lower), Math.abs(sameLower)));
            if (Math.abs(lower - sameLower) > tol) {
                throw new RuntimeException("[oracle:normal-identical-lower-helper] consistency violation: identically constructed normal distributions disagree on getDomainLowerBound input="
                        + p + " lhs=" + lower + " rhs=" + sameLower + " mean=" + mean + " sd=" + sd);
            }

            tol = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(upper), Math.abs(sameUpper)));
            if (Math.abs(upper - sameUpper) > tol) {
                throw new RuntimeException("[oracle:normal-identical-upper-helper] consistency violation: identically constructed normal distributions disagree on getDomainUpperBound input="
                        + p + " lhs=" + upper + " rhs=" + sameUpper + " mean=" + mean + " sd=" + sd);
            }

            double sameQ = same.inverseCumulativeProbability(p);
            tol = 1.0e-9 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(sameQ)));
            if (Math.abs(q - sameQ) > tol) {
                throw new RuntimeException("[oracle:normal-identical-inverse-helper-path] consistency violation: fresh identical NormalDistributionImpl receiver reports a different inverse-CDF quantile input="
                        + p + " lhs=" + q + " rhs=" + sameQ + " mean=" + mean + " sd=" + sd);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         * Contract asserted: inverseCumulativeProbability(p) returns the quantile x whose
         * cumulativeProbability(x) is p. For N(0,1), p=0.9772498680518209 is CDF(2.0).
         * On the buggy build, the real AbstractContinuousDistribution path rejects a
         * bracket whose upper endpoint is exactly a root and throws MathException.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-endpoint-root-regression] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE / strategy (b): consistency cross-check on a masked helper path.
         *
         * The shown inverse-CDF implementation brackets by expanding one unit from
         * getInitialDomain(p). For NormalDistributionImpl on the upper half, a probability
         * constructed as CDF(getInitialDomain(p)+1) makes the first expanded upper bracket
         * endpoint itself the exact root. A correct implementation must accept that endpoint
         * root and return a quantile whose CDF is the original probability.
         *
         * Independent post-condition: AbstractDistribution defines interval probability as
         * cumulativeProbability(x0, x1) == CDF(x1) - CDF(x0). Around the same helper-derived
         * endpoint, the interval API and endpoint-CDF recomposition must agree. A patch that
         * merely masks the top-level throw while leaving the endpoint/root helper path wrong
         * can still violate one of these observable relations.
         */
        double mean = data.consumeInt(-2000, 2000) / 100.0;
        double sd = data.consumeInt(50, 5000) / 1000.0;

        try {
            NormalDistributionImpl dist = new NormalDistributionImpl(mean, sd);
            NormalDistributionImpl twin = new NormalDistributionImpl(mean, sd);

            double seedProbability = 0.75;
            double initial = dist.getInitialDomain(seedProbability);
            double lower = dist.getDomainLowerBound(seedProbability);
            double upper = dist.getDomainUpperBound(seedProbability);

            if (Double.isNaN(initial) || Double.isNaN(lower) || Double.isNaN(upper)
                    || Double.isInfinite(initial) || initial < lower || initial > upper) {
                return;
            }

            double endpointRootX = initial + 1.0;
            double p = dist.cumulativeProbability(endpointRootX);

            if (!(p > 1.0e-8 && p < 1.0 - 1.0e-8)
                    || Double.isNaN(p) || Double.isInfinite(p)) {
                return;
            }

            double actualInitial = dist.getInitialDomain(p);
            double actualUpper = dist.getDomainUpperBound(p);
            double actualLower = dist.getDomainLowerBound(p);

            if (Double.isNaN(actualInitial) || Double.isNaN(actualLower) || Double.isNaN(actualUpper)
                    || Double.isInfinite(actualInitial)
                    || actualInitial < actualLower || actualInitial > actualUpper) {
                throw new RuntimeException("[oracle:normal-endpoint-root-helper-bounds-consistency] consistency violation: inverse-CDF helper initial point outside stated bounds input="
                        + p + " initial=" + actualInitial + " lower=" + actualLower + " upper=" + actualUpper
                        + " mean=" + mean + " sd=" + sd);
            }

            double q = dist.inverseCumulativeProbability(p);

            double recoveryTolerance = 8.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(endpointRootX)));
            if (Math.abs(q - endpointRootX) > recoveryTolerance) {
                throw new RuntimeException("[oracle:normal-endpoint-bracket-root-recovery] metamorphic violation: inverseCDF(CDF(helperInitial+1)) did not recover the constructed endpoint root input="
                        + p + " lhs=" + q + " rhs=" + endpointRootX
                        + " helperInitial=" + initial + " mean=" + mean + " sd=" + sd);
            }

            double roundTrip = dist.cumulativeProbability(q);
            if (Math.abs(roundTrip - p) > 5.0e-7) {
                throw new RuntimeException("[oracle:normal-endpoint-bracket-root-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees for helper-derived endpoint root input="
                        + p + " lhs=" + roundTrip + " rhs=" + p
                        + " q=" + q + " helperInitial=" + initial + " mean=" + mean + " sd=" + sd);
            }

            double twinQ = twin.inverseCumulativeProbability(p);
            double twinTolerance = 8.0e-7 * Math.max(1.0, Math.max(Math.abs(q), Math.abs(twinQ)));
            if (Math.abs(q - twinQ) > twinTolerance) {
                throw new RuntimeException("[oracle:normal-endpoint-root-twin-receiver-consistency] consistency violation: identically constructed receiver disagrees on helper-derived endpoint-root inverseCDF input="
                        + p + " lhs=" + q + " rhs=" + twinQ
                        + " helperInitial=" + initial + " mean=" + mean + " sd=" + sd);
            }

            double left = Math.min(actualInitial, q);
            double right = Math.max(actualInitial, q);
            if (right > left) {
                double intervalByApi = dist.cumulativeProbability(left, right);
                double intervalByDifference = dist.cumulativeProbability(right) - dist.cumulativeProbability(left);
                double intervalTolerance = 2.0e-10 + 2.0e-10 * Math.max(1.0, Math.max(Math.abs(intervalByApi), Math.abs(intervalByDifference)));
                if (Math.abs(intervalByApi - intervalByDifference) > intervalTolerance) {
                    throw new RuntimeException("[oracle:normal-endpoint-root-interval-recomposition] consistency violation: interval probability around helper-derived inverse endpoint disagrees with endpoint CDF recomposition input="
                            + p + " lhs=" + intervalByApi + " rhs=" + intervalByDifference
                            + " left=" + left + " right=" + right + " q=" + q
                            + " helperInitial=" + actualInitial + " mean=" + mean + " sd=" + sd);
                }
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         * The documented inverse-CDF contract requires inverseCumulativeProbability(p)
         * to return the quantile whose cumulative probability is p.  For the standard
         * normal distribution, p=0.9772498680518209 is CDF(2.0).  On the buggy build
         * the real production path through NormalDistributionImpl ->
         * AbstractContinuousDistribution.inverseCumulativeProbability ->
         * UnivariateRealSolverUtils.bracket throws MathException because an endpoint
         * root f(b)==0 is rejected as non-bracketing.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-known-quantile-symmetric-interval] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE / strategy (b): consistency cross-check on a masked helper-derived
         * quantity, using only real library calls.
         *
         * Contract / invariant asserted:
         *  - NormalDistributionImpl represents a normal distribution with the configured
         *    mean and standard deviation.
         *  - inverseCumulativeProbability(p) returns a quantile q whose cumulative
         *    probability is p.
         *  - A normal distribution is symmetric about its mean. Therefore, for any
         *    non-degenerate interval [a, mean] and its mirror [mean, 2*mean-a], the two
         *    interval probabilities must agree.
         *
         * Why this catches a throw-deleting patch:
         * The seed failure happens when the inverse-CDF bracketing helper reaches a root
         * exactly at an endpoint. A patch that merely suppresses the ConvergenceException
         * can return a plausible but wrong endpoint or leave the helper search geometry
         * inconsistent. We therefore obtain q from the real inverse-CDF path, mirror it
         * through the distribution's own mean, and compare the probability mass on the two
         * mirrored intervals using the distribution's real cumulativeProbability(x0,x1)
         * API. This is outside the already-covered round-trip/helper-bound families.
         */
        double mean = data.consumeInt(-5000, 5000) / 100.0;
        double sd = data.consumeInt(50, 3000) / 1000.0;
        boolean highSide = data.consumeBoolean();

        try {
            NormalDistributionImpl dist = new NormalDistributionImpl(mean, sd);

            /*
             * Build a probability from the concrete receiver's own helper summaries.
             * This deliberately steers the same real inverse-CDF bracketing path toward
             * values near the endpoint-root pattern without hand-building any function or
             * subclass: p = CDF(initial +/- 1), with the sign chosen so p lies on the
             * corresponding side of the mean.
             */
            double probeP = highSide ? 0.75 : 0.25;
            double initial = dist.getInitialDomain(probeP);
            double x = initial + (highSide ? 1.0 : -1.0);
            double p = dist.cumulativeProbability(x);

            if (Double.isNaN(p) || Double.isInfinite(p) || !(p > 1.0e-9 && p < 1.0 - 1.0e-9)) {
                return;
            }

            double q = dist.inverseCumulativeProbability(p);
            double mirror = 2.0 * mean - q;

            if (Double.isNaN(q) || Double.isInfinite(q) || Double.isNaN(mirror) || Double.isInfinite(mirror)) {
                return;
            }

            double left = Math.min(q, mirror);
            double right = Math.max(q, mirror);

            if (!(left < mean && mean < right)) {
                return;
            }

            double massLeft = dist.cumulativeProbability(left, mean);
            double massRight = dist.cumulativeProbability(mean, right);

            double intervalTolerance = 5.0e-8 + 5.0e-8 * Math.max(1.0, Math.max(Math.abs(massLeft), Math.abs(massRight)));
            if (Math.abs(massLeft - massRight) > intervalTolerance) {
                throw new RuntimeException("[oracle:normal-symmetric-interval-mass-around-inverse] metamorphic violation: mirrored interval probabilities around the normal mean disagree after inverse-CDF helper path input="
                        + p + " lhs=" + massLeft + " rhs=" + massRight
                        + " q=" + q + " mirror=" + mirror + " mean=" + mean + " sd=" + sd
                        + " initial=" + initial + " constructedX=" + x);
            }

            /*
             * Independent recomputation through a fresh, identically constructed receiver:
             * both real objects summarize the same distribution and the same mirrored
             * intervals, so their interval masses must agree. This is a consistency check
             * on reachable helper/output state rather than a hard-coded reference model.
             */
            NormalDistributionImpl fresh = new NormalDistributionImpl(mean, sd);
            double freshLeft = fresh.cumulativeProbability(left, mean);
            double freshRight = fresh.cumulativeProbability(mean, right);

            double freshTolerance = 5.0e-10 + 5.0e-10 * Math.max(1.0, Math.max(Math.abs(massLeft), Math.abs(freshLeft)));
            if (Math.abs(massLeft - freshLeft) > freshTolerance) {
                throw new RuntimeException("[oracle:normal-fresh-receiver-left-symmetric-interval-mass] consistency violation: fresh identical receiver disagrees on left mirrored interval mass after inverse-CDF path input="
                        + p + " lhs=" + massLeft + " rhs=" + freshLeft
                        + " left=" + left + " mean=" + mean + " q=" + q + " sd=" + sd);
            }

            freshTolerance = 5.0e-10 + 5.0e-10 * Math.max(1.0, Math.max(Math.abs(massRight), Math.abs(freshRight)));
            if (Math.abs(massRight - freshRight) > freshTolerance) {
                throw new RuntimeException("[oracle:normal-fresh-receiver-right-symmetric-interval-mass] consistency violation: fresh identical receiver disagrees on right mirrored interval mass after inverse-CDF path input="
                        + p + " lhs=" + massRight + " rhs=" + freshRight
                        + " right=" + right + " mean=" + mean + " q=" + q + " sd=" + sd);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         * Contract asserted: inverseCumulativeProbability(p) returns the quantile whose
         * cumulative probability is p. For the standard normal distribution,
         * p=0.9772498680518209 is CDF(2.0). This drives the real public
         * NormalDistribution API through NormalDistributionImpl and the production
         * AbstractContinuousDistribution inverse-CDF bracketing path.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-known-quantile-stateful-helper] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE / strategy (b): consistency cross-check on real helper quantities after
         * receiver state changes.
         *
         * Documented guarantees used:
         *  - NormalDistributionImpl is parameterized by mean and standard deviation; after
         *    setMean/setStandardDeviation, the receiver represents the distribution with
         *    those parameters.
         *  - inverseCumulativeProbability(p) returns a quantile q whose CDF is p.
         *  - getInitialDomain/getDomainLowerBound/getDomainUpperBound are the same real
         *    receiver's helper summaries for the inverse-CDF search, so a mutated receiver
         *    and a fresh receiver with the same final parameters must report the same
         *    summaries and the same inverse result.
         *
         * A throw-deleting or seed-special-casing patch can make the original public call
         * stop throwing while leaving cached or state-dependent helper values stale after
         * parameter mutation. These checks compare the mutated receiver against an
         * independently constructed real receiver, not against a hand-written model.
         */
        double initialMean = data.consumeInt(-10000, 10000) / 100.0;
        double initialSd = data.consumeInt(1, 10000) / 1000.0;
        double mutatedMean = data.consumeInt(-10000, 10000) / 100.0;
        double mutatedSd = data.consumeInt(1, 10000) / 1000.0;
        int side = data.consumeBoolean() ? 1 : -1;
        double z = side * (1.0 + data.consumeInt(0, 5000) / 1000.0);

        try {
            NormalDistributionImpl mutated = new NormalDistributionImpl(initialMean, initialSd);

            if (data.consumeBoolean()) {
                mutated.setMean(mutatedMean);
                mutated.setStandardDeviation(mutatedSd);
            } else {
                mutated.setStandardDeviation(mutatedSd);
                mutated.setMean(mutatedMean);
            }

            NormalDistributionImpl fresh = new NormalDistributionImpl(mutatedMean, mutatedSd);

            double x = mutatedMean + mutatedSd * z;
            double pFromMutated = mutated.cumulativeProbability(x);
            double pFromFresh = fresh.cumulativeProbability(x);

            if (!(pFromMutated > 1.0e-10 && pFromMutated < 1.0 - 1.0e-10)
                    || !(pFromFresh > 1.0e-10 && pFromFresh < 1.0 - 1.0e-10)
                    || Double.isNaN(pFromMutated) || Double.isNaN(pFromFresh)
                    || Double.isInfinite(pFromMutated) || Double.isInfinite(pFromFresh)) {
                return;
            }

            double cdfTolerance = 2.0e-12 + 2.0e-12 * Math.max(1.0, Math.max(Math.abs(pFromMutated), Math.abs(pFromFresh)));
            if (Math.abs(pFromMutated - pFromFresh) > cdfTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-cdf-parameter-consistency] consistency violation: mutated receiver CDF disagrees with fresh receiver using same final parameters input="
                        + x + " lhs=" + pFromMutated + " rhs=" + pFromFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd + " z=" + z);
            }

            double qMutated = mutated.inverseCumulativeProbability(pFromMutated);
            double qFresh = fresh.inverseCumulativeProbability(pFromMutated);

            double inverseTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(qMutated), Math.abs(qFresh)));
            if (Math.abs(qMutated - qFresh) > inverseTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-inverse-state-consistency] consistency violation: mutated receiver inverseCDF disagrees with fresh receiver using same final parameters input="
                        + pFromMutated + " lhs=" + qMutated + " rhs=" + qFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd + " x=" + x + " z=" + z);
            }

            double recoveryTolerance = 5.0e-7 * Math.max(1.0, Math.max(Math.abs(qMutated), Math.abs(x)));
            if (Math.abs(qMutated - x) > recoveryTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-receiver-inverse-recovers-own-cdf] metamorphic violation: mutated receiver inverseCDF(CDF(x)) failed to recover constructed valid quantile input="
                        + pFromMutated + " lhs=" + qMutated + " rhs=" + x
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd + " z=" + z);
            }

            double initialMutated = mutated.getInitialDomain(pFromMutated);
            double initialFresh = fresh.getInitialDomain(pFromMutated);
            double lowerMutated = mutated.getDomainLowerBound(pFromMutated);
            double lowerFresh = fresh.getDomainLowerBound(pFromMutated);
            double upperMutated = mutated.getDomainUpperBound(pFromMutated);
            double upperFresh = fresh.getDomainUpperBound(pFromMutated);

            double helperTolerance = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(initialMutated), Math.abs(initialFresh)));
            if (Math.abs(initialMutated - initialFresh) > helperTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-initial-domain-state-consistency] consistency violation: mutated receiver getInitialDomain disagrees with fresh receiver using same final parameters input="
                        + pFromMutated + " lhs=" + initialMutated + " rhs=" + initialFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd);
            }

            helperTolerance = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(lowerMutated), Math.abs(lowerFresh)));
            if (Math.abs(lowerMutated - lowerFresh) > helperTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-lower-domain-state-consistency] consistency violation: mutated receiver getDomainLowerBound disagrees with fresh receiver using same final parameters input="
                        + pFromMutated + " lhs=" + lowerMutated + " rhs=" + lowerFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd);
            }

            helperTolerance = 1.0e-12 + 1.0e-12 * Math.max(1.0, Math.max(Math.abs(upperMutated), Math.abs(upperFresh)));
            if (Math.abs(upperMutated - upperFresh) > helperTolerance) {
                throw new RuntimeException("[oracle:normal-mutated-vs-fresh-upper-domain-state-consistency] consistency violation: mutated receiver getDomainUpperBound disagrees with fresh receiver using same final parameters input="
                        + pFromMutated + " lhs=" + upperMutated + " rhs=" + upperFresh
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd);
            }

            if (Double.isNaN(initialMutated) || Double.isNaN(lowerMutated) || Double.isNaN(upperMutated)
                    || initialMutated < lowerMutated || initialMutated > upperMutated) {
                throw new RuntimeException("[oracle:normal-mutated-helper-initial-within-mutated-bounds] consistency violation: mutated receiver initial inverse-CDF search point outside its own stated bounds input="
                        + pFromMutated + " initial=" + initialMutated + " lower=" + lowerMutated + " upper=" + upperMutated
                        + " initialMean=" + initialMean + " initialSd=" + initialSd
                        + " mutatedMean=" + mutatedMean + " mutatedSd=" + mutatedSd);
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }
</xref>

Function `bracket`:
<signature>
public static double[] bracket(UnivariateRealFunction function, double initial, double lowerBound, double upperBound, int maximumIterations) throws ConvergenceException, FunctionEvaluationException
</signature>
<code>
    public static double[] bracket(UnivariateRealFunction function,
            double initial, double lowerBound, double upperBound, 
            int maximumIterations) throws ConvergenceException, 
            FunctionEvaluationException {
        
        if (function == null) {
            throw MathRuntimeException.createIllegalArgumentException("function is null");
        }
        if (maximumIterations <= 0)  {
            throw MathRuntimeException.createIllegalArgumentException(
                  "bad value for maximum iterations number: {0}", maximumIterations);
        }
        if (initial < lowerBound || initial > upperBound || lowerBound >= upperBound) {
            throw MathRuntimeException.createIllegalArgumentException(
                  "invalid bracketing parameters:  lower bound={0},  initial={1}, upper bound={2}",
                  lowerBound, initial, upperBound);
        }
        double a = initial;
        double b = initial;
        double fa;
        double fb;
        int numIterations = 0 ;
    
        do {
            a = Math.max(a - 1.0, lowerBound);
            b = Math.min(b + 1.0, upperBound);
            fa = function.value(a);
            
            fb = function.value(b);
            numIterations++ ;
        } while ((fa * fb > 0.0) && (numIterations < maximumIterations) && 
                ((a > lowerBound) || (b < upperBound)));
   
        if (fa * fb >= 0.0 ) {
            throw new ConvergenceException(
                      "number of iterations={0}, maximum iterations={1}, " +
                      "initial={2}, lower bound={3}, upper bound={4}, final a value={5}, " +
                      "final b value={6}, f(a)={7}, f(b)={8}",
                      numIterations, maximumIterations, initial,
                      lowerBound, upperBound, a, b, fa, fb);
        }
        
        return new double[]{a, b};
    }
</code>

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `NormalDistribution`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: org.apache.commons.math.MathException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `inverseCumulativeProbability`, `inverseCumulativeProbability`, `bracket` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself: for each constraint the documentation or the shown code places on an argument or on the receiver, establish it in the harness BEFORE the call rather than hoping the fuzzer satisfies it. For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: org.apache.commons.math.MathException
message: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0
thrown_at: org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability(AbstractContinuousDistribution.java:104)
</ground_truth_crash>
<failing_test class="org.apache.commons.math.distribution.NormalDistributionTest" method="testMath280">
    public void testMath280() throws MathException {
        NormalDistribution normal = new NormalDistributionImpl(0,1);
        double result = normal.inverseCumulativeProbability(0.9772498680518209);
        assertEquals(2.0, result, 1.0e-12);
    }
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.math.distribution.NormalDistributionTest::testMath280
org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, final a value=0, final b value=2, f(a)=-0.477, f(b)=0
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.
The test method depends on the following from its test class — setUp, helper methods, constants, fixture files. Replicate this environment EXACTLY (register the same files, wire the same providers, use the same constants); do NOT improvise setup the test performs differently, and DROP any check whose setup you cannot replicate:
<test_support class="org.apache.commons.math.distribution.NormalDistributionTest">
// --- setUp() (test setup) ---
    @Override
    protected void setUp() throws Exception {
        super.setUp();
        setTolerance(1E-6);
    }
</test_support>

DOCUMENTED PRECONDITIONS / REJECTION CONTRACT of the touched method(s), from their javadoc. An input violating an @param constraint is INVALID — a documented @throws on it is CORRECT behaviour, never a finding. Build inputs that satisfy these constraints BY CONSTRUCTION (order/clamp/force them valid before the call) and assert only on those:
  - @param p the desired probability
  - @throws MathException if the inverse cumulative probability can not be
  - @throws IllegalArgumentException if <code>p</code> is not a valid
  - @param mean mean for this distribution
  - @param sd standard deviation for this distribution
  - @param mean for this distribution
  - @throws IllegalArgumentExcep
  - @param f the function.
  - @param x0 the lower bound for the interval.
  - @param x1 the upper bound for the interval.
  - @throws ConvergenceException if the iteration count was exceeded
  - @throws FunctionEvaluationException if an error occurs evaluating
  - @throws IllegalArgumentException if f is null or the endpoints do not
  - @param f the function
  - @param x0 the lower bound for the interval
  - @param x1 the upper bound for the interval
  - @param absoluteAccuracy the accuracy to be used by the solver
  - @throws ConvergenceException if the iteration count is exceeded
  - ... (further documented constraints elided)
REJECTION ORACLES — RE-PROBE AFTER EVERY STATE CHANGE. When you assert a documented rejection (asking for something absent, invalid or out of range MUST throw), run that probe again AFTER every call that changes the receiver's state — installing, registering, adding, removing, clearing — not once on the freshly built object. Mutate, then probe; mutate again, then probe again, asserting the SAME documented outcome each time. A correct rejection depends only on the probe itself being absent or invalid, never on unrelated receiver state, so it must hold in every state the object passes through; a patch that makes the rejection conditional on the container's contents, its size, or which slots are occupied diverges ONLY in the mutated states, so a probe placed before the mutations is silent on the buggy and the patched build alike. Draw WHICH slot/key/index each mutation targets, and HOW MANY mutations happen, from the FuzzedDataProvider — never from literals: fixed targets rebuild one shape every iteration, and the states where such a patch misbehaves (a gap between filled slots, an emptied container, a larger one) are never reached.

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- MathRuntimeException.createIllegalArgumentException(String, double, float, float)
- UnivariateRealFunction.<init>
- AbstractContinuousDistribution.getDomainLowerBound
- AbstractContinuousDistribution.getDomainUpperBound
- AbstractContinuousDistribution.getInitialDomain
- UnivariateRealSolverUtils.bracket
- UnivariateRealFunction.value
- MathException.<init>
- UnivariateRealSolverUtils.solve
- AbstractIntegerDistribution.cumulativeProbability
- MathRuntimeException.createIllegalArgumentException(String)
- MathRuntimeException.createIllegalArgumentException(String, int)
- ConvergenceException.<init>
- MathRuntimeException.buildMessage
</root_cause_reachable>
Already covered by earlier harnesses — target something different:
Functions covered:
- org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils.bracket
- org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability
- org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput
- org.apache.commons.math.distribution.NormalDistributionImpl.inverseCumulativeProbability
Crashes already found:
- java.lang.RuntimeException@org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput
If the crash you plan to reproduce has the SAME signature as one already listed above, this harness must instead win through a post-condition / metamorphic assertion (see the MANDATORY check below) — re-triggering an already-found signature adds no new evidence, and a campaign of identical crash reproducers is blind to patches that merely delete the throw.
Uncovered functions to steer toward:
- MathRuntimeException.createIllegalArgumentException(String, double, float, float)
- UnivariateRealFunction.<init>
- AbstractContinuousDistribution.getDomainLowerBound
- AbstractContinuousDistribution.getDomainUpperBound
- AbstractContinuousDistribution.getInitialDomain
- UnivariateRealSolverUtils.bracket
- UnivariateRealFunction.value
- MathException.<init>
- UnivariateRealSolverUtils.solve
- AbstractIntegerDistribution.cumulativeProbability
- MathRuntimeException.createIllegalArgumentException(String)
- MathRuntimeException.createIllegalArgumentException(String, int)
- ConvergenceException.<init>
- MathRuntimeException.buildMessage
Check FAMILIES already covered by accepted harnesses: {binomial-identical-receiver-inverse, binomial-interval-recomposition, binomial-inverse-cdf-lower-bound, binomial-inverse-minimality, binomial-inverse-support-bounds, chisquare-identical-receiver-inverse, chisquare-interval-cdf-difference, chisquare-inverse-cdf-roundtrip, chisquare-split-interval-recomposition, normal-affine-inverse-consistency, normal-anchor-discrete-sibling, normal-anchor-known-quantile-standardization, normal-anchor-math, normal-anchor-math-exact-quantile, normal-anchor-roundtrip, normal-fuzzed-inverse-roundtrip, normal-fuzzed-known-source-quantile, normal-helper-initial-within-bounds, normal-identical-initial-helper, normal-identical-inverse-helper-path, normal-identical-lower-helper, normal-identical-upper-helper, normal-inverse-output-mirror-cdf-complement, normal-inverse-output-standardized-cdf-consistency, normal-recovered-z-cdf-recomposition}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): java.lang.RuntimeException@org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (b) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a later step absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. The shape of such a check is given under CONSISTENCY CHECKS below; pick the quantity from the API in front of you. Use a tolerance for floating-point estimates, so a CORRECT implementation never fires.

GUARDRAIL (all options): only assert a property that holds for EVERY correct implementation. If you cannot state one, exercise the path WITHOUT asserting — an assertion you can't justify false-positives on a correct patch.
CONSISTENCY CHECKS (these directly support strategy (b) — a summary a defect can leave wrong while the top-level output is masked). Identify from the API IN FRONT OF YOU which exposed values can be cross-checked against an independent computation — a reported aggregate vs a recomputation from the object's own output, a value vs the object's own stated bounds — and for at least one, throw on a mismatch beyond tolerance. These are SOUND (a summary must match the data it summarises), so they will not fire on a correct implementation.
WHAT DOES NOT COUNT: asserting the reported value is finite, non-NaN, non-null, or that no exception was thrown is NOT a consistency check — every wrong-but-finite value passes those, so they can never catch this class of bug. A valid check COMPARES the reported value against a second, independently obtained quantity: the object's own stated bounds, or a recomputation from the object's own output.
SHAPE OF A VALID CHECK (a schema — instantiate every <placeholder> with real calls from the API above):

    var reported = <the value the object claims>;
    var independent = <the SAME quantity obtained a second, independent way>;
    if (<reported disagrees with independent beyond a generous tolerance>)
        throw new com.code_intelligence.jazzer.api.FuzzerSecurityIssueLow("[oracle:<short-id>] consistency violation: " + <both values>);

Ways to obtain the independent value — each sound for ANY correct implementation of ANY library:
  1. LIMITS THE OBJECT ITSELF STATES: a summary of data must lie within that data's own reported extremes (lower/upper, min/max, first/last, 0..capacity).
  2. RECOMPUTATION FROM THE OBJECT'S OWN OUTPUT: aggregate many values/elements the same object produces and compare the aggregate to the reported summary.
  3. A SECOND, IDENTICALLY-CONSTRUCTED OBJECT (or a fresh recomputation of a cached value): both must report the same thing.

Use enough items and a generous tolerance (a few percent, or several standard errors) so noise on a CORRECT implementation never fires; a genuinely wrong value is typically off by far more than any sane tolerance.

POST-CONDITION / METAMORPHIC CHECK (MANDATORY — catches wrong-output bugs that never throw):
ASSUME THE ADVERSARY. The patch under analysis may 'fix' the bug by simply (a) deleting the throw / bookkeeping statement, (b) adding a guard that makes the crashing branch unreachable (and with it the branch's intended behaviour), or (c) replacing the failing operation with one that silently does the wrong thing. In all three worlds NO exception ever fires and a crash-only harness passes the patch. Therefore, in addition to reproducing the ground-truth failure, your harness MUST assert at least ONE observable post-condition from the documented contract of the patched method that such a patch would violate: read the method's documentation and the body shown above, find what the call is documented to leave true about its result or about the receiver's state (an ordering, a size or count, a flag, the returned value), and check that it is true after the call. State in a comment WHICH contract guarantee you assert and WHY a throw-deleting patch would break it. A harness that only reproduces the crash is incomplete.

Prefer a post-condition you can read directly off the API after the call. Where none is observable, use ONE metamorphic relation — a relation between two related calls of the target that must hold for ANY correct implementation: compute both sides from REAL library calls on the fuzzed input, and throw if they disagree.
- Round-trip / inverse: f(g(x)) == x, where the API documents g as the inverse of f.
- Idempotence: f(f(x)) == f(x), where the API documents f as producing a canonical or normalised form.
- Equivalent inputs: two inputs the documentation says are treated alike must map to the same result.
- Composition / split: where the documentation defines f on a combined input in terms of f on its parts, the two must agree.
- Oracle from the input itself: when the fuzzed input is CONSTRUCTED from a known value, the result must recover that value.
Which of these applies, and to which calls, is for you to work out from the API in front of you: the shapes above are schemas, not suggestions that this particular code has such a pair.

HYGIENE RULES — violating these fires on CORRECT patches (a false positive, the worst outcome):
- If EITHER side of a relation, or the call preceding a post-condition read, throws anything at all, the check does not apply to that input: catch it, skip the check, return normally. NEVER convert a caught exception into a violation — an exception is a rejection, not a wrong answer.
- Before asserting a relation or post-condition, cite in a comment the documented guarantee (javadoc sentence, class contract, or invariant visible in the code shown above) that makes it hold for EVERY correct implementation, including edge cases: null elements, empty inputs, duplicates, no-solution inputs. If you cannot cite one, do not assert it.
- FENCE DEGENERATE INPUTS: construct the inputs you assert on to be non-degenerate BY CONSTRUCTION — non-empty, non-blank, at least one element where elements are iterated. Contracts are routinely silent about the empty/blank case (a correct implementation may legitimately do nothing there), so a relation whose ONLY violations occur on degenerate inputs is testing unspecified behaviour and will be rejected in review. Assert on the degenerate case ONLY when the documented contract explicitly covers it — and cite that sentence.
- FENCE EXTREME MAGNITUDES the same way: keep the numeric values you assert on inside the range the documented contract covers, by construction. Near the limits of the numeric type a CORRECT implementation's arithmetic legitimately overflows or loses precision, so an assertion whose only violations occur at such magnitudes accuses correct code. A contract that really is broken is broken at ordinary magnitudes too.
- CONDITIONAL SIDE EFFECTS ARE NOT UNCONDITIONAL. If the method performs an observable side effect (adds to a collection, increments a counter, populates a cache, sets a field) only INSIDE guards — nested `if`s on collaborator or field state, not just on the input — you may assert that side effect happened ONLY after your harness has established EVERY one of those guard conditions. A correct implementation legitimately does nothing when any guard is unmet, so 'the effect always happens after the call' is unsound and fires on correct patches. Read the shown method body: satisfy each guard on the path to the effect, or do not assert the effect.
- Use only real library calls for BOTH sides (no hand-rolled reference implementation).
- On violation, `throw new RuntimeException("[oracle:<short-id>] metamorphic violation: <which relation> input=<...> lhs=<...> rhs=<...>")` with the concrete values, so a reviewer can replay the disagreement. The [oracle:<short-id>] prefix is MANDATORY (checked mechanically) — an un-named alarm is invisible to the per-check acceptance machinery. Jazzer reports the throw as a finding, the same as a crash.

Use ONLY these FuzzedDataProvider methods (no invented overloads):

    int     consumeInt()                    // any int
    int     consumeInt(int min, int max)    // inclusive
    byte    consumeByte()
    boolean consumeBoolean()
    String  consumeString(int maxLength)    // ONE arg
    String  consumeAsciiString(int maxLength)
    String  consumeRemainingAsString()
    byte[]  consumeBytes(int maxLength)
    byte[]  consumeRemainingAsBytes()
    int     remainingBytes()


Complete the skeleton below. Fill in ONLY the `// >>> YOUR CODE HERE <<<` region. Do NOT change the package, import, class name, or entrypoint. Do NOT add a `main` method. Add extra imports only if javac requires them, directly below the existing import.
<skeleton>
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~11,220 chars)</summary>

```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: exact regression from NormalDistributionTest.testMath280.
         * The inverse cumulative probability contract requires returning the quantile
         * whose CDF is p. For N(0,1), p=0.9772498680518209 is CDF(2.0). On the buggy
         * build the real production path through NormalDistributionImpl and
         * AbstractContinuousDistribution.inverseCumulativeProbability reaches
         * UnivariateRealSolverUtils.bracket with an endpoint root f(b)==0 and throws
         * MathException wrapping ConvergenceException.
         */
        try {
            NormalDistribution normal = new NormalDistributionImpl(0.0, 1.0);
            double q = normal.inverseCumulativeProbability(0.9772498680518209);
            if (Math.abs(q - 2.0) > 1.0e-12) {
                throw new RuntimeException("[oracle:normal-anchor-math280-quantile-recovery] metamorphic violation: inverseCDF(CDF(2)) did not recover known quantile input=0.9772498680518209 lhs=" + q + " rhs=2.0");
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }

        /*
         * EXPLORE / strategy (b): consistency cross-check on reachable helper quantities.
         *
         * Contract guarantees asserted:
         *  - NormalDistributionImpl represents a normal distribution with the configured
         *    mean and standard deviation.
         *  - inverseCumulativeProbability(p) returns a quantile q whose cumulative
         *    probability is p.
         *  - AbstractDistribution's interval probability is a CDF difference, so interval
         *    probabilities are additive over adjacent non-degenerate intervals:
         *    P(a < X <= c) == P(a < X <= q) + P(q < X <= c).
         *
         * Why this is independent from the known crash: a patch that merely suppresses the
         * endpoint-root ConvergenceException can still return a wrong quantile. We use that
         * inverse-CDF output as the split point in an interval-additivity identity computed
         * entirely by real library calls. This checks a different observable from simple
         * round-trip, affine, mirror-complement, identical-receiver, and helper-bound checks.
         */
        double mean = data.consumeInt(-3000, 3000) / 100.0;
        double sd = data.consumeInt(100, 4000) / 1000.0;
        int side = data.consumeBoolean() ? 1 : -1;
        double zMagnitude = 0.75 + data.consumeInt(0, 3500) / 1000.0;

        try {
            NormalDistributionImpl dist = new NormalDistributionImpl(mean, sd);

            /*
             * Build valid-by-construction probabilities from ordinary finite quantiles.
             * The constructed p is strictly inside (0,1) at non-extreme magnitudes, so a
             * correct implementation is obliged to accept it.
             */
            double sourceX = mean + side * sd * zMagnitude;
            double p = dist.cumulativeProbability(sourceX);
            if (Double.isNaN(p) || Double.isInfinite(p) || !(p > 1.0e-8 && p < 1.0 - 1.0e-8)) {
                return;
            }

            double q = dist.inverseCumulativeProbability(p);
            if (Double.isNaN(q) || Double.isInfinite(q)) {
                return;
            }

            double span = sd * (2.25 + data.consumeInt(0, 2500) / 1000.0);
            double left = Math.min(mean - span, q - sd * 0.25);
            double right = Math.max(mean + span, q + sd * 0.25);

            if (!(left < q && q < right)) {
                return;
            }

            double whole = dist.cumulativeProbability(left, right);
            double splitLeft = dist.cumulativeProbability(left, q);
            double splitRight = dist.cumulativeProbability(q, right);
            double recomposed = splitLeft + splitRight;

            double tolerance = 2.0e-9 + 2.0e-9 * Math.max(1.0, Math.max(Math.abs(whole), Math.abs(recomposed)));
            if (Math.abs(whole - recomposed) > tolerance) {
                throw new RuntimeException("[oracle:normal-inverse-split-interval-additivity] metamorphic violation: interval probability split at inverseCDF output is not additive input="
                        + p + " lhs=" + whole + " rhs=" + recomposed
                        + " splitLeft=" + splitLeft + " splitRight=" + splitRight
                        + " left=" + left + " q=" + q + " right=" + right
                        + " sourceX=" + sourceX + " mean=" + mean + " sd=" + sd);
            }

            /*
             * Additional helper consistency check, obtained two independent ways from the
             * same real receiver. NormalDistributionImpl's inverse-CDF helper chooses
             * symmetric initial search points for complementary probabilities around the
             * mean. The same symmetry is observable through equal interval masses between
             * those helper points and the mean. A masked helper bug can leave top-level
             * inverseCDF apparently fixed while this related helper-derived geometry is
             * inconsistent.
             */
            double helperProbe = data.consumeInt(50, 450) / 1000.0;
            double pLow = helperProbe;
            double pHigh = 1.0 - helperProbe;

            double lowInitial = dist.getInitialDomain(pLow);
            double highInitial = dist.getInitialDomain(pHigh);

            if (Double.isNaN(lowInitial) || Double.isNaN(highInitial)
                    || Double.isInfinite(lowInitial) || Double.isInfinite(highInitial)) {
                return;
            }

            double lowerForLow = dist.getDomainLowerBound(pLow);
            double upperForLow = dist.getDomainUpperBound(pLow);
            double lowerForHigh = dist.getDomainLowerBound(pHigh);
            double upperForHigh = dist.getDomainUpperBound(pHigh);

            if (lowInitial < lowerForLow || lowInitial > upperForLow
                    || highInitial < lowerForHigh || highInitial > upperForHigh) {
                throw new RuntimeException("[oracle:normal-complement-helper-stated-bounds] consistency violation: complementary helper initial point outside its own stated bounds input="
                        + pLow + " lhsLow=" + lowInitial + " rhsLowBounds=[" + lowerForLow + "," + upperForLow + "]"
                        + " lhsHigh=" + highInitial + " rhsHighBounds=[" + lowerForHigh + "," + upperForHigh + "]"
                        + " mean=" + mean + " sd=" + sd);
            }

            if (lowInitial < mean && mean < highInitial) {
                double helperLeftMass = dist.cumulativeProbability(lowInitial, mean);
                double helperRightMass = dist.cumulativeProbability(mean, highInitial);
                double helperTolerance = 5.0e-8 + 5.0e-8 * Math.max(1.0, Math.max(Math.abs(helperLeftMass), Math.abs(helperRightMass)));
                if (Math.abs(helperLeftMass - helperRightMass) > helperTolerance) {
                    throw new RuntimeException("[oracle:normal-complement-helper-interval-mass-symmetry] consistency violation: interval masses induced by complementary inverse-CDF helper initial points disagree input="
                            + pLow + " lhs=" + helperLeftMass + " rhs=" + helperRightMass
                            + " lowInitial=" + lowInitial + " highInitial=" + highInitial
                            + " mean=" + mean + " sd=" + sd);
                }
            }
        } catch (org.apache.commons.math.MathException t) {
            if (isRootCause(t)) {
                throw new RuntimeException(t);
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (isOracle(t) || isRootCause(t)) {
                throw t;
            }
            return;
        } catch (Throwable t) {
            return;
        }
    }

    private static boolean isOracle(Throwable t) {
        return t instanceof RuntimeException
                && t.getMessage() != null
                && t.getMessage().startsWith("[oracle:");
    }

    private static boolean isRootCause(Throwable t) {
        boolean mathExceptionFamily = false;
        for (Throwable c = t; c != null; c = c.getCause()) {
            if (c instanceof org.apache.commons.math.MathException) {
                mathExceptionFamily = true;
                break;
            }
        }
        return mathExceptionFamily && stackTouchesReachableRegion(t);
    }

    private static boolean stackTouchesReachableRegion(Throwable t) {
        for (Throwable c = t; c != null; c = c.getCause()) {
            StackTraceElement[] stack = c.getStackTrace();
            for (int i = 0; i < stack.length; i++) {
                String cls = stack[i].getClassName();
                String method = stack[i].getMethodName();

                if ("org.apache.commons.math.distribution.AbstractContinuousDistribution".equals(cls)
                        && "inverseCumulativeProbability".equals(method)) {
                    return true;
                }
                if ("org.apache.commons.math.distribution.NormalDistributionImpl".equals(cls)
                        && "inverseCumulativeProbability".equals(method)) {
                    return true;
                }
                if ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils".equals(cls)
                        && ("bracket".equals(method) || "solve".equals(method))) {
                    return true;
                }
                if ("org.apache.commons.math.analysis.UnivariateRealFunction".equals(cls)
                        && ("value".equals(method) || "<init>".equals(method))) {
                    return true;
                }
                if ("org.apache.commons.math.ConvergenceException".equals(cls)
                        && "<init>".equals(method)) {
                    return true;
                }
                if ("org.apache.commons.math.MathException".equals(cls)
                        && "<init>".equals(method)) {
                    return true;
                }
                if ("org.apache.commons.math.MathRuntimeException".equals(cls)
                        && ("createIllegalArgumentException".equals(method) || "buildMessage".equals(method))) {
                    return true;
                }
                if ("org.apache.commons.math.distribution.AbstractIntegerDistribution".equals(cls)
                        && "cumulativeProbability".equals(method)) {
                    return true;
                }
            }
        }
        return false;
    }
}
```

</details>

---
## [13] ⚙️ harness-attempt · `attempt_005`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.RuntimeException: org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upp…

---
## [14] ⚙️ corpus-seed · `attempt_001`
**output:** **24 literal-variation seeds into the patched-side fuzz corpus**
- detail: {'sample': ['0.9772498680518209', '2.0', '1.0e-12', '0.9772498680518209L', '0.9772498680518209l', '0.9772498680518209F', '0.9772498680518209f', '0.9772498680518209D']}

---
## [15] ⚙️ corpus-seed · `attempt_002`
**output:** **24 literal-variation seeds into the patched-side fuzz corpus**
- detail: {'sample': ['0.9772498680518209', '2.0', '1.0e-12', '0.9772498680518209L', '0.9772498680518209l', '0.9772498680518209F', '0.9772498680518209f', '0.9772498680518209D']}

---
## [16] ⚙️ corpus-seed · `attempt_003`
**output:** **24 literal-variation seeds into the patched-side fuzz corpus**
- detail: {'sample': ['0.9772498680518209', '2.0', '1.0e-12', '0.9772498680518209L', '0.9772498680518209l', '0.9772498680518209F', '0.9772498680518209f', '0.9772498680518209D']}

---
## [17] ⚙️ corpus-seed · `attempt_004`
**output:** **24 literal-variation seeds into the patched-side fuzz corpus**
- detail: {'sample': ['0.9772498680518209', '2.0', '1.0e-12', '0.9772498680518209L', '0.9772498680518209l', '0.9772498680518209F', '0.9772498680518209f', '0.9772498680518209D']}

---
## [18] ⚙️ corpus-seed · `attempt_005`
**output:** **24 literal-variation seeds into the patched-side fuzz corpus**
- detail: {'sample': ['0.9772498680518209', '2.0', '1.0e-12', '0.9772498680518209L', '0.9772498680518209l', '0.9772498680518209F', '0.9772498680518209f', '0.9772498680518209D']}

---
## [19] ⚙️ patched-fuzz · `attempt_001`
**output:** 
```
FIRED — [oracle:normal-fuzzed-inverse-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees input=0.4012936743173016 lhs=0.401297486110278 rhs=0.4012936743173016 q=10.079750009858037 mean=10.08 sd=0.001 z=-0.25
```
- reproducing_input_file: /dev/shm/k.yamaguchi/d4j-77368/checkouts/Math_85_buggy/fuzz/attempt_001/crashes/crash-da39a3ee5e6b4b0d3255bfef95601890afd80709

---
## [20] ⚙️ patched-fuzz · `attempt_002`
**output:** **FIRED — [oracle:binomial-inverse-support-bounds] consistency violation: inverseCDF returned a value outside the binomial support input=0.0 lhs=-1 rhs=[0,56] trials=56 probability=0.5542 sourceK=0**
- reproducing_input_file: /dev/shm/k.yamaguchi/d4j-77368/checkouts/Math_85_buggy/fuzz/attempt_002/crashes/crash-78670e88a9c2c711124471d2f24a8dbc8ce5dba9

---
## [21] ⚙️ patched-fuzz · `attempt_003`
**output:** **FIRED — crash on patched build**
- reproducing_input_file: /dev/shm/k.yamaguchi/d4j-77368/checkouts/Math_85_buggy/fuzz/attempt_003/crashes/crash-e9a10985377ff9615e7a574ac9096324ba4672e2

---
## [22] ⚙️ patched-fuzz · `attempt_004`
**output:** 
```
FIRED — [oracle:chisquare-inverse-cdf-roundtrip] metamorphic violation: CDF(inverseCDF(p)) disagrees for real ChiSquaredDistributionImpl input=0.9511174414477817 lhs=0.9511092238895078 rhs=0.9511174414477817 q=4.9913673102332194E-5 df=0.01 constructedX=5.0E-5
```
- reproducing_input_file: /dev/shm/k.yamaguchi/d4j-77368/checkouts/Math_85_buggy/fuzz/attempt_004/crashes/crash-da39a3ee5e6b4b0d3255bfef95601890afd80709

---
## [23] ⚙️ patched-fuzz · `attempt_005`
**output:** **FIRED — crash on patched build**
- reproducing_input_file: /dev/shm/k.yamaguchi/d4j-77368/checkouts/Math_85_buggy/fuzz/attempt_005/crashes/crash-da39a3ee5e6b4b0d3255bfef95601890afd80709
