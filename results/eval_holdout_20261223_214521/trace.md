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
  "FailureTest(test_class='org.apache.commons.math.distribution.NormalDistributionTest', test_method='testMath280', source_path='/dev/shm/k.yamaguchi/d4j-77586/checkouts/Math_85_buggy/src/test/org/apache/commons/math/distribution/NormalDistributionTest.java', method_source='    public void testMath280() throws MathException {\\n        NormalDistribution normal = new NormalDistributionImpl(0,1);\\n        double result = normal.inverseCumulativeProbability(0.9772498680518209);\\n        assertEquals(2.0, result, 1.0e-12);\\n    }', exception_type='org.apache.commons.math.MathException', failure_message=None, support_source=None)"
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
<details><summary>▸ output — modified_files": [ (~69,360 chars)</summary>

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
        "public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {\n        NormalDistribution anchor = new NormalDistributionImpl(0, 1);\n        final double anchorQuantile;\n        try {\n            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);\n        } catch (MathException ex) {\n            for (StackTraceElement frame : ex.getStackTrace()) {\n                if ((\"org.apache.commons.math.distribution.AbstractContinuousDistribution\"\n                        .equals(frame.getClassName())\n                        || \"org.apache.commons.math.distribution.NormalDistributionImpl\"\n                        .equals(frame.getClassName()))\n                        && \"inverseCumulativeProbability\".equals(frame.getMethodName())) {\n                    throw new RuntimeException(\n                            \"[oracle:normal-anchor] valid inverse CDF failed\", ex);\n                }\n                if (\"org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils\"\n                        .equals(frame.getClassName())\n                        && \"bracket\".equals(frame.getMethodName())) {\n                    throw new RuntimeException(\n                            \"[oracle:normal-anchor] valid inverse CDF failed\", ex);\n                }\n            }\n            return;\n        } catch (RuntimeException ex) {\n            return;\n        }\n\n        // The inverse-CDF contract requires this known probability to recover\n        // quantile 2; merely suppressing the bracketing throw would not suffice.\n        if (Double.isNaN(anchorQuantile)\n                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {\n            throw new RuntimeException(\n                    \"[oracle:normal-anchor-value] metamorphic violation:\"\n                            + \" known inverse quantile input=0.9772498680518209\"\n                            + \" lhs=\" + anchorQuantile + \" rhs=2.0\");\n        }\n\n        int mean = data.consumeInt(-5, 5);\n        int sd = data.consumeInt(1, 4);\n        int step = data.consumeInt(-2, 2);\n        int width = data.consumeInt(1, 3);\n        double x = mean + sd * step;\n        double y = x + sd * width;\n        NormalDistribution normal = new NormalDistributionImpl(mean, sd);\n\n        final double p;\n        final double quantile;\n        final double recovered;\n        final double interval;\n        final double endpointDifference;\n        try {\n            p = normal.cumulativeProbability(x);\n            if (!(p > 0.001 && p < 0.999)) {\n                return;\n            }\n            quantile = normal.inverseCumulativeProbability(p);\n            recovered = normal.cumulativeProbability(quantile);\n            interval = normal.cumulativeProbability(x, y);\n            endpointDifference =\n                    normal.cumulativeProbability(y) - normal.cumulativeProbability(x);\n        } catch (MathException ex) {\n            for (StackTraceElement frame : ex.getStackTrace()) {\n                if ((\"org.apache.commons.math.distribution.AbstractContinuousDistribution\"\n                        .equals(frame.getClassName())\n                        || \"org.apache.commons.math.distribution.NormalDistributionImpl\"\n                        .equals(frame.getClassName()))\n                        && \"inverseCumulativeProbability\".equals(frame.getMethodName())) {\n                    throw new RuntimeException(\n                            \"[oracle:normal-explore] valid inverse CDF failed\", ex);\n                }\n                if (\"org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils\"\n                        .equals(frame.getClassName())\n                        && \"bracket\".equals(frame.getMethodName())) {\n                    throw new RuntimeException(\n                            \"[oracle:normal-explore] valid inverse CDF failed\", ex);\n                }\n            }\n            return;\n        } catch (RuntimeException ex) {\n            return;\n        }\n\n        // The documented inverse-CDF relation requires CDF(inverseCDF(p)) = p\n        // for these interior probabilities; a throw-deleting patch returning a\n        // wrong quantile violates it.\n        if (Double.isNaN(recovered) || Math.abs(recovered - p) > 2.0e-5) {\n            throw new RuntimeException(\n                    \"[oracle:normal-roundtrip] metamorphic violation:\"\n                            + \" CDF(inverseCDF(p)) input=\" + p\n                            + \" lhs=\" + recovered + \" rhs=\" + p);\n        }\n\n        // The interval-CDF implementation defines its result as the difference\n        // of its endpoint CDFs. Both computations must therefore agree.\n        if (Double.isNaN(interval) || Double.isNaN(endpointDifference)\n                || Math.abs(interval - endpointDifference) > 2.0e-5) {\n            throw new RuntimeException(\n                    \"[oracle:normal-interval] metamorphic violation:\"\n                            + \" interval CDF versus endpoint difference input=\"\n                            + x + \",\" + y + \" lhs=\" + interval\n                            + \" rhs=\" + endpointDifference);\n        }\n    }",
        "public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {\n        NormalDistribution anchor = new NormalDistributionImpl(0, 1);\n        final double anchorQuantile;\n        try {\n            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);\n        } catch (MathException ex) {\n            if (inTargetRegion(ex)) {\n                throw new RuntimeException(\n                        \"[oracle:normal-known-quantile] valid inverse CDF failed\", ex);\n            }\n            return;\n        } catch (RuntimeException ex) {\n            return;\n        }\n\n        // The inverse-CDF contract requires this probability to recover its\n        // known quantile, 2. Deleting the solver failure without finding the\n        // root would not satisfy that contract.\n        if (Double.isNaN(anchorQuantile)\n                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {\n            throw new RuntimeException(\n                    \"[oracle:normal-known-quantile] metamorphic violation:\"\n                            + \" known inverse quantile input=0.9772498680518209\"\n                            + \" lhs=\" + anchorQuantile + \" rhs=2.0\");\n        }\n\n        int mean = data.consumeInt(-4, 4);\n        int sd = data.consumeInt(1, 4);\n        int halfSteps = data.consumeInt(-6, 6);\n        double x = mean + sd * halfSteps / 2.0;\n\n        NormalDistribution original = new NormalDistributionImpl(mean, sd);\n        NormalDistribution scaled = new NormalDistributionImpl(2.0 * mean, 2.0 * sd);\n\n        final double probability;\n        final double originalQuantile;\n        final double scaledQuantile;\n        final double scaledProbability;\n        try {\n            probability = original.cumulativeProbability(x);\n            if (!(probability > 0.001 && probability < 0.999)) {\n                return;\n            }\n            originalQuantile = original.inverseCumulativeProbability(probability);\n            scaledQuantile = scaled.inverseCumulativeProbability(probability);\n            scaledProbability = scaled.cumulativeProbability(2.0 * x);\n        } catch (Exception ex) {\n            // Neither side of a relation can be checked unless all calls return.\n            return;\n        }\n\n        // Scaling both the mean and standard deviation of a normal\n        // distribution scales its quantiles by the same positive factor.\n        // Comparing two real receivers catches a wrong finite inverse result\n        // even if the original bracketing exception has been suppressed.\n        if (Double.isNaN(originalQuantile) || Double.isNaN(scaledQuantile)\n                || Math.abs(scaledQuantile - 2.0 * originalQuantile) > 1.0e-4) {\n            throw new RuntimeException(\n                    \"[oracle:normal-scale-quantile] metamorphic violation:\"\n                            + \" inverse-CDF scaling input=\" + probability\n                            + \" lhs=\" + scaledQuantile\n                            + \" rhs=\" + (2.0 * originalQuantile));\n        }\n\n        // The same normal-distribution scaling contract independently\n        // requires the CDF at the scaled observation to retain its probability.\n        if (Double.isNaN(scaledProbability)\n                || Math.abs(scaledProbability - probability) > 2.0e-5) {\n            throw new RuntimeException(\n                    \"[oracle:normal-scale-cdf] metamorphic violation:\"\n                            + \" CDF scaling input=\" + x\n                            + \" lhs=\" + scaledProbability\n                            + \" rhs=\" + probability);\n        }\n    }",
        "public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {\n        // Exact receiver and probability from NormalDistributionTest.testMath280.\n        NormalDistribution anchor = new NormalDistributionImpl(0, 1);\n        final double anchorQuantile;\n        try {\n            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);\n        } catch (MathException ex) {\n            if (inTargetRegion(ex)) {\n                throw new RuntimeException(\n                        \"[oracle:normal-test280] valid inverse CDF failed\", ex);\n            }\n            return;\n        } catch (RuntimeException ex) {\n            return;\n        }\n\n        // The inverse-CDF contract requires this probability to recover 2.\n        // Merely deleting the failing throw would not satisfy that contract.\n        if (Double.isNaN(anchorQuantile)\n                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {\n            throw new RuntimeException(\n                    \"[oracle:normal-test280-value] metamorphic violation:\"\n                            + \" known inverse quantile input=0.9772498680518209\"\n                            + \" lhs=\" + anchorQuantile + \" rhs=2.0\");\n        }\n\n        int mean = data.consumeInt(-5, 5);\n        int sd = data.consumeInt(1, 4);\n        int halfSteps = data.consumeInt(1, 6);\n        double distance = sd * halfSteps / 2.0;\n        double left = mean - distance;\n        double right = mean + distance;\n        NormalDistribution normal = new NormalDistributionImpl(mean, sd);\n\n        final double leftProbability;\n        final double rightProbability;\n        final double leftQuantile;\n        final double rightQuantile;\n        final double reportedMass;\n        try {\n            leftProbability = normal.cumulativeProbability(left);\n            rightProbability = normal.cumulativeProbability(right);\n            if (!(leftProbability > 0.001 && leftProbability < 0.5\n                    && rightProbability > 0.5 && rightProbability < 0.999)) {\n                return;\n            }\n            leftQuantile = normal.inverseCumulativeProbability(leftProbability);\n            rightQuantile = normal.inverseCumulativeProbability(rightProbability);\n            reportedMass = normal.cumulativeProbability(left, right);\n        } catch (Exception ex) {\n            // A relation cannot be checked unless every participating call returns.\n            return;\n        }\n\n        // A normal distribution is symmetric about its mean. Consequently,\n        // inverse quantiles at reflected observations sum to twice the mean;\n        // a throw-deleting patch that returns incorrect quantiles breaks this.\n        double quantileSum = leftQuantile + rightQuantile;\n        if (Double.isNaN(quantileSum)\n                || Math.abs(quantileSum - 2.0 * mean) > 1.0e-4) {\n            throw new RuntimeException(\n                    \"[oracle:normal-reflected-quantiles] metamorphic violation:\"\n                            + \" reflected inverse quantiles input=\"\n                            + leftProbability + \",\" + rightProbability\n                            + \" lhs=\" + quantileSum + \" rhs=\" + (2.0 * mean));\n        }\n\n        // Normal symmetry also makes the mass between reflected endpoints\n        // equal to one minus twice the lower-tail CDF. This independently\n        // cross-checks the reported interval mass against a tail quantity.\n        double independentMass = 1.0 - 2.0 * leftProbability;\n        if (Double.isNaN(reportedMass)\n                || Math.abs(reportedMass - independentMass) > 2.0e-5) {\n            throw new RuntimeException(\n                    \"[oracle:normal-reflected-band-mass] metamorphic violation:\"\n                            + \" symmetric interval mass input=\" + left + \",\" + right\n                            + \" lhs=\" + reportedMass + \" rhs=\" + independentMass);\n        }\n    }",
        "public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {\n        // Exact receiver and probability from NormalDistributionTest.testMath280.\n        NormalDistribution anchor = new NormalDistributionImpl(0, 1);\n        final double anchorQuantile;\n        try {\n            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);\n        } catch (IllegalArgumentException ex) {\n            return;\n        } catch (MathException ex) {\n            boolean inTarget = false;\n            for (StackTraceElement frame : ex.getStackTrace()) {\n                String name = frame.getClassName();\n                String method = frame.getMethodName();\n                if ((\"org.apache.commons.math.distribution.AbstractContinuousDistribution\"\n                        .equals(name)\n                        && \"inverseCumulativeProbability\".equals(method))\n                        || (\"org.apache.commons.math.distribution.NormalDistributionImpl\"\n                        .equals(name)\n                        && \"inverseCumulativeProbability\".equals(method))\n                        || (\"org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils\"\n                        .equals(name)\n                        && (\"bracket\".equals(method) || \"solve\".equals(method)))) {\n                    inTarget = true;\n                    break;\n                }\n            }\n            if (inTarget) {\n                throw new RuntimeException(\n                        \"[oracle:normal-seed-convergence] valid inverse CDF failed\", ex);\n            }\n            return;\n        } catch (RuntimeException ex) {\n            return;\n        }\n\n        // The inverse-CDF contract requires the known probability to recover\n        // quantile 2; merely deleting the bracketing failure would not suffice.\n        if (Double.isNaN(anchorQuantile)\n                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {\n            throw new RuntimeException(\n                    \"[oracle:normal-seed-quantile] metamorphic violation: known inverse quantile\"\n                            + \" input=0.9772498680518209 lhs=\" + anchorQuantile\n                            + \" rhs=2.0\");\n        }\n\n        int mean = data.consumeInt(-5, 5);\n        int sd = data.consumeInt(1, 4);\n        int halfSteps = data.consumeInt(-6, 6);\n        double x = mean + sd * halfSteps / 2.0;\n        NormalDistribution normal = new NormalDistributionImpl(mean, sd);\n\n        try {\n            double p = normal.cumulativeProbability(x);\n            if (p > 0.001 && p < 0.999) {\n                double quantile = normal.inverseCumulativeProbability(p);\n                // The inverse-CDF contract requires inverseCDF(CDF(x)) to\n                // recover an ordinary interior observation x.\n                if (Double.isNaN(quantile) || Math.abs(quantile - x) > 1.0e-4) {\n                    throw new RuntimeException(\n                            \"[oracle:normal-input-recovery] metamorphic violation:\"\n                                    + \" inverseCDF(CDF(x)) input=\" + x\n                                    + \" lhs=\" + quantile + \" rhs=\" + x);\n                }\n            }\n        } catch (MathException ex) {\n            return;\n        } catch (RuntimeException ex) {\n            if (ex.getMessage() != null\n                    && ex.getMessage().startsWith(\"[oracle:normal-input-recovery]\")) {\n                throw ex;\n            }\n            return;\n        }\n\n        int median = data.consumeInt(-4, 4);\n        int scale = data.consumeInt(1, 4);\n        int quarterSteps = data.consumeInt(-8, 8);\n        int width = data.consumeInt(1, 4);\n        double left = median + scale * quarterSteps / 4.0;\n        double right = left + scale * width / 4.0;\n        CauchyDistribution cauchy = new CauchyDistributionImpl(median, scale);\n        CauchyDistribution twin = new CauchyDistributionImpl(median, scale);\n\n        final double probability;\n        final double quantile;\n        final double independentlyReportedProbability;\n        final double interval;\n        final double endpointDifference;\n        try {\n            probability = cauchy.cumulativeProbability(left);\n            if (!(probability > 0.0 && probability < 1.0)) {\n                return;\n            }\n            quantile = cauchy.inverseCumulativeProbability(probability);\n            independentlyReportedProbability = twin.cumulativeProbability(quantile);\n            interval = cauchy.cumulativeProbability(left, right);\n            endpointDifference =\n                    twin.cumulativeProbability(right) - twin.cumulativeProbability(left);\n        } catch (Exception ex) {\n            // Neither consistency relation applies unless all calls return.\n            return;\n        }\n\n        // The inverse-CDF contract says CDF(inverseCDF(p)) equals the interior\n        // probability p. A separately constructed receiver supplies the CDF.\n        if (Double.isNaN(independentlyReportedProbability)\n                || Math.abs(independentlyReportedProbability - probability) > 2.0e-5) {\n            throw new RuntimeException(\n                    \"[oracle:cauchy-twin-probability] metamorphic violation:\"\n                            + \" twin CDF of inverse quantile input=\" + probability\n                            + \" lhs=\" + independentlyReportedProbability\n                            + \" rhs=\" + probability);\n        }\n\n        // The interval-CDF implementation defines its result as the difference\n        // between endpoint CDFs. A twin recomputes those endpoints independently.\n        if (Double.isNaN(interval) || Double.isNaN(endpointDifference)\n                || Math.abs(interval - endpointDifference) > 2.0e-5) {\n            throw new RuntimeException(\n                    \"[oracle:cauchy-interval-recomputation] metamorphic violation:\"\n                            + \" interval CDF input=\" + left + \",\" + right\n                            + \" lhs=\" + interval + \" rhs=\" + endpointDifference);\n        }\n    }",
        "public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {\n        NormalDistribution anchor = new NormalDistributionImpl(0, 1);\n        final double anchorProbability = 0.9772498680518209;\n        final double anchorQuantile;\n\n        try {\n            anchorQuantile = anchor.inverseCumulativeProbability(anchorProbability);\n        } catch (IllegalArgumentException ex) {\n            return;\n        } catch (MathException ex) {\n            for (StackTraceElement frame : ex.getStackTrace()) {\n                if ((\"org.apache.commons.math.distribution.AbstractContinuousDistribution\"\n                        .equals(frame.getClassName())\n                        && \"inverseCumulativeProbability\".equals(frame.getMethodName()))\n                        || (\"org.apache.commons.math.distribution.NormalDistributionImpl\"\n                        .equals(frame.getClassName())\n                        && \"inverseCumulativeProbability\".equals(frame.getMethodName()))\n                        || (\"org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils\"\n                        .equals(frame.getClassName())\n                        && (\"bracket\".equals(frame.getMethodName())\n                            || \"solve\".equals(frame.getMethodName())))) {\n                    throw new RuntimeException(\n                            \"[oracle:normal-anchor-partition] valid inverse CDF failed\", ex);\n                }\n            }\n            return;\n        } catch (RuntimeException ex) {\n            return;\n        }\n\n        // The inverse-CDF contract requires this probability to recover its\n        // known quantile, 2. Deleting the bracketing throw without finding the\n        // root would not satisfy that contract.\n        if (Double.isNaN(anchorQuantile)\n                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {\n            throw new RuntimeException(\n                    \"[oracle:normal-anchor-partition-value] metamorphic violation:\"\n                            + \" known inverse quantile input=\" + anchorProbability\n                            + \" lhs=\" + anchorQuantile + \" rhs=2.0\");\n        }\n\n        int mean = data.consumeInt(-5, 5);\n        int sd = data.consumeInt(1, 4);\n        int leftStep = data.consumeInt(-5, 1);\n        int firstWidth = data.consumeInt(1, 3);\n        int secondWidth = data.consumeInt(1, 3);\n\n        double left = mean + sd * leftStep / 2.0;\n        double middle = left + sd * firstWidth / 2.0;\n        double right = middle + sd * secondWidth / 2.0;\n        NormalDistribution normal = new NormalDistributionImpl(mean, sd);\n\n        final double probability;\n        final double quantile;\n        final double whole;\n        final double first;\n        final double second;\n        try {\n            probability = normal.cumulativeProbability(middle);\n            if (!(probability > 0.001 && probability < 0.999)) {\n                return;\n            }\n            quantile = normal.inverseCumulativeProbability(probability);\n            whole = normal.cumulativeProbability(left, right);\n            first = normal.cumulativeProbability(left, quantile);\n            second = normal.cumulativeProbability(quantile, right);\n        } catch (Exception ex) {\n            return;\n        }\n\n        // The interval-CDF implementation defines mass as the difference of\n        // endpoint CDFs. Splitting an interval at its inverse-CDF quantile must\n        // therefore preserve its total mass. This cross-check can detect a\n        // wrong-but-finite quantile even when the anchor no longer throws.\n        if (quantile >= left && quantile <= right\n                && (Double.isNaN(whole) || Double.isNaN(first)\n                    || Double.isNaN(second)\n                    || Math.abs(whole - (first + second)) > 2.0e-5)) {\n            throw new RuntimeException(\n                    \"[oracle:normal-quantile-partition] metamorphic violation:\"\n                            + \" interval mass partition input=\" + left + \",\"\n                            + middle + \",\" + right + \" lhs=\" + whole\n                            + \" rhs=\" + (first + second));\n        }\n    }"
      ],
      "xref_names": [
        "[org.apache.commons.math.distribution.FuzzHarness].fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider)",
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
## [4] 🧠 LLM call — **harness generation** — model `gpt-6-sol`
<details><summary>▸ Prompt (2 message(s), ~60,170 chars)</summary>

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
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException ex) {
            for (StackTraceElement frame : ex.getStackTrace()) {
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                        .equals(frame.getClassName())
                        || "org.apache.commons.math.distribution.NormalDistributionImpl"
                        .equals(frame.getClassName()))
                        && "inverseCumulativeProbability".equals(frame.getMethodName())) {
                    throw new RuntimeException(
                            "[oracle:normal-anchor] valid inverse CDF failed", ex);
                }
                if ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                        .equals(frame.getClassName())
                        && "bracket".equals(frame.getMethodName())) {
                    throw new RuntimeException(
                            "[oracle:normal-anchor] valid inverse CDF failed", ex);
                }
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires this known probability to recover
        // quantile 2; merely suppressing the bracketing throw would not suffice.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-anchor-value] metamorphic violation:"
                            + " known inverse quantile input=0.9772498680518209"
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int step = data.consumeInt(-2, 2);
        int width = data.consumeInt(1, 3);
        double x = mean + sd * step;
        double y = x + sd * width;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        final double p;
        final double quantile;
        final double recovered;
        final double interval;
        final double endpointDifference;
        try {
            p = normal.cumulativeProbability(x);
            if (!(p > 0.001 && p < 0.999)) {
                return;
            }
            quantile = normal.inverseCumulativeProbability(p);
            recovered = normal.cumulativeProbability(quantile);
            interval = normal.cumulativeProbability(x, y);
            endpointDifference =
                    normal.cumulativeProbability(y) - normal.cumulativeProbability(x);
        } catch (MathException ex) {
            for (StackTraceElement frame : ex.getStackTrace()) {
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                        .equals(frame.getClassName())
                        || "org.apache.commons.math.distribution.NormalDistributionImpl"
                        .equals(frame.getClassName()))
                        && "inverseCumulativeProbability".equals(frame.getMethodName())) {
                    throw new RuntimeException(
                            "[oracle:normal-explore] valid inverse CDF failed", ex);
                }
                if ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                        .equals(frame.getClassName())
                        && "bracket".equals(frame.getMethodName())) {
                    throw new RuntimeException(
                            "[oracle:normal-explore] valid inverse CDF failed", ex);
                }
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The documented inverse-CDF relation requires CDF(inverseCDF(p)) = p
        // for these interior probabilities; a throw-deleting patch returning a
        // wrong quantile violates it.
        if (Double.isNaN(recovered) || Math.abs(recovered - p) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-roundtrip] metamorphic violation:"
                            + " CDF(inverseCDF(p)) input=" + p
                            + " lhs=" + recovered + " rhs=" + p);
        }

        // The interval-CDF implementation defines its result as the difference
        // of its endpoint CDFs. Both computations must therefore agree.
        if (Double.isNaN(interval) || Double.isNaN(endpointDifference)
                || Math.abs(interval - endpointDifference) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-interval] metamorphic violation:"
                            + " interval CDF versus endpoint difference input="
                            + x + "," + y + " lhs=" + interval
                            + " rhs=" + endpointDifference);
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException ex) {
            if (inTargetRegion(ex)) {
                throw new RuntimeException(
                        "[oracle:normal-known-quantile] valid inverse CDF failed", ex);
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires this probability to recover its
        // known quantile, 2. Deleting the solver failure without finding the
        // root would not satisfy that contract.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-known-quantile] metamorphic violation:"
                            + " known inverse quantile input=0.9772498680518209"
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-4, 4);
        int sd = data.consumeInt(1, 4);
        int halfSteps = data.consumeInt(-6, 6);
        double x = mean + sd * halfSteps / 2.0;

        NormalDistribution original = new NormalDistributionImpl(mean, sd);
        NormalDistribution scaled = new NormalDistributionImpl(2.0 * mean, 2.0 * sd);

        final double probability;
        final double originalQuantile;
        final double scaledQuantile;
        final double scaledProbability;
        try {
            probability = original.cumulativeProbability(x);
            if (!(probability > 0.001 && probability < 0.999)) {
                return;
            }
            originalQuantile = original.inverseCumulativeProbability(probability);
            scaledQuantile = scaled.inverseCumulativeProbability(probability);
            scaledProbability = scaled.cumulativeProbability(2.0 * x);
        } catch (Exception ex) {
            // Neither side of a relation can be checked unless all calls return.
            return;
        }

        // Scaling both the mean and standard deviation of a normal
        // distribution scales its quantiles by the same positive factor.
        // Comparing two real receivers catches a wrong finite inverse result
        // even if the original bracketing exception has been suppressed.
        if (Double.isNaN(originalQuantile) || Double.isNaN(scaledQuantile)
                || Math.abs(scaledQuantile - 2.0 * originalQuantile) > 1.0e-4) {
            throw new RuntimeException(
                    "[oracle:normal-scale-quantile] metamorphic violation:"
                            + " inverse-CDF scaling input=" + probability
                            + " lhs=" + scaledQuantile
                            + " rhs=" + (2.0 * originalQuantile));
        }

        // The same normal-distribution scaling contract independently
        // requires the CDF at the scaled observation to retain its probability.
        if (Double.isNaN(scaledProbability)
                || Math.abs(scaledProbability - probability) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-scale-cdf] metamorphic violation:"
                            + " CDF scaling input=" + x
                            + " lhs=" + scaledProbability
                            + " rhs=" + probability);
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // Exact receiver and probability from NormalDistributionTest.testMath280.
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException ex) {
            if (inTargetRegion(ex)) {
                throw new RuntimeException(
                        "[oracle:normal-test280] valid inverse CDF failed", ex);
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires this probability to recover 2.
        // Merely deleting the failing throw would not satisfy that contract.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-test280-value] metamorphic violation:"
                            + " known inverse quantile input=0.9772498680518209"
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int halfSteps = data.consumeInt(1, 6);
        double distance = sd * halfSteps / 2.0;
        double left = mean - distance;
        double right = mean + distance;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        final double leftProbability;
        final double rightProbability;
        final double leftQuantile;
        final double rightQuantile;
        final double reportedMass;
        try {
            leftProbability = normal.cumulativeProbability(left);
            rightProbability = normal.cumulativeProbability(right);
            if (!(leftProbability > 0.001 && leftProbability < 0.5
                    && rightProbability > 0.5 && rightProbability < 0.999)) {
                return;
            }
            leftQuantile = normal.inverseCumulativeProbability(leftProbability);
            rightQuantile = normal.inverseCumulativeProbability(rightProbability);
            reportedMass = normal.cumulativeProbability(left, right);
        } catch (Exception ex) {
            // A relation cannot be checked unless every participating call returns.
            return;
        }

        // A normal distribution is symmetric about its mean. Consequently,
        // inverse quantiles at reflected observations sum to twice the mean;
        // a throw-deleting patch that returns incorrect quantiles breaks this.
        double quantileSum = leftQuantile + rightQuantile;
        if (Double.isNaN(quantileSum)
                || Math.abs(quantileSum - 2.0 * mean) > 1.0e-4) {
            throw new RuntimeException(
                    "[oracle:normal-reflected-quantiles] metamorphic violation:"
                            + " reflected inverse quantiles input="
                            + leftProbability + "," + rightProbability
                            + " lhs=" + quantileSum + " rhs=" + (2.0 * mean));
        }

        // Normal symmetry also makes the mass between reflected endpoints
        // equal to one minus twice the lower-tail CDF. This independently
        // cross-checks the reported interval mass against a tail quantity.
        double independentMass = 1.0 - 2.0 * leftProbability;
        if (Double.isNaN(reportedMass)
                || Math.abs(reportedMass - independentMass) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-reflected-band-mass] metamorphic violation:"
                            + " symmetric interval mass input=" + left + "," + right
                            + " lhs=" + reportedMass + " rhs=" + independentMass);
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // Exact receiver and probability from NormalDistributionTest.testMath280.
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (IllegalArgumentException ex) {
            return;
        } catch (MathException ex) {
            boolean inTarget = false;
            for (StackTraceElement frame : ex.getStackTrace()) {
                String name = frame.getClassName();
                String method = frame.getMethodName();
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                        .equals(name)
                        && "inverseCumulativeProbability".equals(method))
                        || ("org.apache.commons.math.distribution.NormalDistributionImpl"
                        .equals(name)
                        && "inverseCumulativeProbability".equals(method))
                        || ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                        .equals(name)
                        && ("bracket".equals(method) || "solve".equals(method)))) {
                    inTarget = true;
                    break;
                }
            }
            if (inTarget) {
                throw new RuntimeException(
                        "[oracle:normal-seed-convergence] valid inverse CDF failed", ex);
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires the known probability to recover
        // quantile 2; merely deleting the bracketing failure would not suffice.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-seed-quantile] metamorphic violation: known inverse quantile"
                            + " input=0.9772498680518209 lhs=" + anchorQuantile
                            + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int halfSteps = data.consumeInt(-6, 6);
        double x = mean + sd * halfSteps / 2.0;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        try {
            double p = normal.cumulativeProbability(x);
            if (p > 0.001 && p < 0.999) {
                double quantile = normal.inverseCumulativeProbability(p);
                // The inverse-CDF contract requires inverseCDF(CDF(x)) to
                // recover an ordinary interior observation x.
                if (Double.isNaN(quantile) || Math.abs(quantile - x) > 1.0e-4) {
                    throw new RuntimeException(
                            "[oracle:normal-input-recovery] metamorphic violation:"
                                    + " inverseCDF(CDF(x)) input=" + x
                                    + " lhs=" + quantile + " rhs=" + x);
                }
            }
        } catch (MathException ex) {
            return;
        } catch (RuntimeException ex) {
            if (ex.getMessage() != null
                    && ex.getMessage().startsWith("[oracle:normal-input-recovery]")) {
                throw ex;
            }
            return;
        }

        int median = data.consumeInt(-4, 4);
        int scale = data.consumeInt(1, 4);
        int quarterSteps = data.consumeInt(-8, 8);
        int width = data.consumeInt(1, 4);
        double left = median + scale * quarterSteps / 4.0;
        double right = left + scale * width / 4.0;
        CauchyDistribution cauchy = new CauchyDistributionImpl(median, scale);
        CauchyDistribution twin = new CauchyDistributionImpl(median, scale);

        final double probability;
        final double quantile;
        final double independentlyReportedProbability;
        final double interval;
        final double endpointDifference;
        try {
            probability = cauchy.cumulativeProbability(left);
            if (!(probability > 0.0 && probability < 1.0)) {
                return;
            }
            quantile = cauchy.inverseCumulativeProbability(probability);
            independentlyReportedProbability = twin.cumulativeProbability(quantile);
            interval = cauchy.cumulativeProbability(left, right);
            endpointDifference =
                    twin.cumulativeProbability(right) - twin.cumulativeProbability(left);
        } catch (Exception ex) {
            // Neither consistency relation applies unless all calls return.
            return;
        }

        // The inverse-CDF contract says CDF(inverseCDF(p)) equals the interior
        // probability p. A separately constructed receiver supplies the CDF.
        if (Double.isNaN(independentlyReportedProbability)
                || Math.abs(independentlyReportedProbability - probability) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:cauchy-twin-probability] metamorphic violation:"
                            + " twin CDF of inverse quantile input=" + probability
                            + " lhs=" + independentlyReportedProbability
                            + " rhs=" + probability);
        }

        // The interval-CDF implementation defines its result as the difference
        // between endpoint CDFs. A twin recomputes those endpoints independently.
        if (Double.isNaN(interval) || Double.isNaN(endpointDifference)
                || Math.abs(interval - endpointDifference) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:cauchy-interval-recomputation] metamorphic violation:"
                            + " interval CDF input=" + left + "," + right
                            + " lhs=" + interval + " rhs=" + endpointDifference);
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorProbability = 0.9772498680518209;
        final double anchorQuantile;

        try {
            anchorQuantile = anchor.inverseCumulativeProbability(anchorProbability);
        } catch (IllegalArgumentException ex) {
            return;
        } catch (MathException ex) {
            for (StackTraceElement frame : ex.getStackTrace()) {
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                        .equals(frame.getClassName())
                        && "inverseCumulativeProbability".equals(frame.getMethodName()))
                        || ("org.apache.commons.math.distribution.NormalDistributionImpl"
                        .equals(frame.getClassName())
                        && "inverseCumulativeProbability".equals(frame.getMethodName()))
                        || ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                        .equals(frame.getClassName())
                        && ("bracket".equals(frame.getMethodName())
                            || "solve".equals(frame.getMethodName())))) {
                    throw new RuntimeException(
                            "[oracle:normal-anchor-partition] valid inverse CDF failed", ex);
                }
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires this probability to recover its
        // known quantile, 2. Deleting the bracketing throw without finding the
        // root would not satisfy that contract.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-anchor-partition-value] metamorphic violation:"
                            + " known inverse quantile input=" + anchorProbability
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int leftStep = data.consumeInt(-5, 1);
        int firstWidth = data.consumeInt(1, 3);
        int secondWidth = data.consumeInt(1, 3);

        double left = mean + sd * leftStep / 2.0;
        double middle = left + sd * firstWidth / 2.0;
        double right = middle + sd * secondWidth / 2.0;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        final double probability;
        final double quantile;
        final double whole;
        final double first;
        final double second;
        try {
            probability = normal.cumulativeProbability(middle);
            if (!(probability > 0.001 && probability < 0.999)) {
                return;
            }
            quantile = normal.inverseCumulativeProbability(probability);
            whole = normal.cumulativeProbability(left, right);
            first = normal.cumulativeProbability(left, quantile);
            second = normal.cumulativeProbability(quantile, right);
        } catch (Exception ex) {
            return;
        }

        // The interval-CDF implementation defines mass as the difference of
        // endpoint CDFs. Splitting an interval at its inverse-CDF quantile must
        // therefore preserve its total mass. This cross-check can detect a
        // wrong-but-finite quantile even when the anchor no longer throws.
        if (quantile >= left && quantile <= right
                && (Double.isNaN(whole) || Double.isNaN(first)
                    || Double.isNaN(second)
                    || Math.abs(whole - (first + second)) > 2.0e-5)) {
            throw new RuntimeException(
                    "[oracle:normal-quantile-partition] metamorphic violation:"
                            + " interval mass partition input=" + left + ","
                            + middle + "," + right + " lhs=" + whole
                            + " rhs=" + (first + second));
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
<details open><summary>▸ Output (~4,706 chars)</summary>

```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import org.apache.commons.math.MathException;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        try {
            double quantile = anchor.inverseCumulativeProbability(0.9772498680518209);

            // An inverse CDF must recover the known quantile for this probability.
            // Merely suppressing the bracketing failure would not ensure that.
            if (Double.isNaN(quantile) || Math.abs(quantile - 2.0) > 1.0e-5) {
                throw new RuntimeException(
                        "[oracle:normal-anchor] metamorphic violation: known inverse quantile"
                                + " input=0.9772498680518209 lhs=" + quantile
                                + " rhs=2.0");
            }
        } catch (MathException ex) {
            if (inTargetRegion(ex)) {
                throw new RuntimeException(
                        "[oracle:normal-anchor-failure] valid inverse CDF failed", ex);
            }
            return;
        } catch (IllegalArgumentException ex) {
            return;
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int halfSteps = data.consumeInt(-6, 6);
        int width = data.consumeInt(1, 4);
        double x = mean + sd * halfSteps / 2.0;
        double y = x + sd * width / 2.0;

        NormalDistribution normal = new NormalDistributionImpl(mean, sd);
        NormalDistribution twin = new NormalDistributionImpl(mean, sd);

        final double probability;
        final double quantile;
        final double recovered;
        final double interval;
        final double endpointDifference;
        try {
            probability = normal.cumulativeProbability(x);
            if (!(probability > 0.001 && probability < 0.999)) {
                return;
            }
            quantile = normal.inverseCumulativeProbability(probability);
            recovered = twin.cumulativeProbability(quantile);
            interval = normal.cumulativeProbability(x, y);
            endpointDifference =
                    twin.cumulativeProbability(y) - twin.cumulativeProbability(x);
        } catch (IllegalArgumentException ex) {
            return;
        } catch (MathException ex) {
            if (inTargetRegion(ex)) {
                throw new RuntimeException(
                        "[oracle:normal-explore-failure] valid inverse CDF failed", ex);
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires CDF(inverseCDF(p)) to recover an
        // interior probability. A second real receiver recomputes the CDF.
        if (Double.isNaN(recovered) || Math.abs(recovered - probability) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-roundtrip] metamorphic violation:"
                            + " CDF(inverseCDF(p)) input=" + probability
                            + " lhs=" + recovered + " rhs=" + probability);
        }

        // AbstractDistribution defines interval probability as the difference
        // between its endpoint CDFs; the twin independently recomputes them.
        if (Double.isNaN(interval) || Double.isNaN(endpointDifference)
                || Math.abs(interval - endpointDifference) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-interval] metamorphic violation:"
                            + " interval CDF input=" + x + "," + y
                            + " lhs=" + interval + " rhs=" + endpointDifference);
        }
    }

    private static boolean inTargetRegion(MathException ex) {
        for (StackTraceElement frame : ex.getStackTrace()) {
            String className = frame.getClassName();
            String method = frame.getMethodName();
            if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                    .equals(className)
                    || "org.apache.commons.math.distribution.NormalDistributionImpl"
                    .equals(className))
                    && "inverseCumulativeProbability".equals(method)) {
                return true;
            }
            if ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                    .equals(className)
                    && ("bracket".equals(method) || "solve".equals(method))) {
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
- trigger: java.lang.RuntimeException: [oracle:normal-anchor-failure] valid inverse CDF failed

---
## [6] 🧠 LLM call — **harness generation** — model `gpt-6-sol`
<details><summary>▸ Prompt (2 message(s), ~62,299 chars, 1 new)</summary>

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
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException ex) {
            for (StackTraceElement frame : ex.getStackTrace()) {
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                        .equals(frame.getClassName())
                        || "org.apache.commons.math.distribution.NormalDistributionImpl"
                        .equals(frame.getClassName()))
                        && "inverseCumulativeProbability".equals(frame.getMethodName())) {
                    throw new RuntimeException(
                            "[oracle:normal-anchor] valid inverse CDF failed", ex);
                }
                if ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                        .equals(frame.getClassName())
                        && "bracket".equals(frame.getMethodName())) {
                    throw new RuntimeException(
                            "[oracle:normal-anchor] valid inverse CDF failed", ex);
                }
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires this known probability to recover
        // quantile 2; merely suppressing the bracketing throw would not suffice.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-anchor-value] metamorphic violation:"
                            + " known inverse quantile input=0.9772498680518209"
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int step = data.consumeInt(-2, 2);
        int width = data.consumeInt(1, 3);
        double x = mean + sd * step;
        double y = x + sd * width;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        final double p;
        final double quantile;
        final double recovered;
        final double interval;
        final double endpointDifference;
        try {
            p = normal.cumulativeProbability(x);
            if (!(p > 0.001 && p < 0.999)) {
                return;
            }
            quantile = normal.inverseCumulativeProbability(p);
            recovered = normal.cumulativeProbability(quantile);
            interval = normal.cumulativeProbability(x, y);
            endpointDifference =
                    normal.cumulativeProbability(y) - normal.cumulativeProbability(x);
        } catch (MathException ex) {
            for (StackTraceElement frame : ex.getStackTrace()) {
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                        .equals(frame.getClassName())
                        || "org.apache.commons.math.distribution.NormalDistributionImpl"
                        .equals(frame.getClassName()))
                        && "inverseCumulativeProbability".equals(frame.getMethodName())) {
                    throw new RuntimeException(
                            "[oracle:normal-explore] valid inverse CDF failed", ex);
                }
                if ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                        .equals(frame.getClassName())
                        && "bracket".equals(frame.getMethodName())) {
                    throw new RuntimeException(
                            "[oracle:normal-explore] valid inverse CDF failed", ex);
                }
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The documented inverse-CDF relation requires CDF(inverseCDF(p)) = p
        // for these interior probabilities; a throw-deleting patch returning a
        // wrong quantile violates it.
        if (Double.isNaN(recovered) || Math.abs(recovered - p) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-roundtrip] metamorphic violation:"
                            + " CDF(inverseCDF(p)) input=" + p
                            + " lhs=" + recovered + " rhs=" + p);
        }

        // The interval-CDF implementation defines its result as the difference
        // of its endpoint CDFs. Both computations must therefore agree.
        if (Double.isNaN(interval) || Double.isNaN(endpointDifference)
                || Math.abs(interval - endpointDifference) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-interval] metamorphic violation:"
                            + " interval CDF versus endpoint difference input="
                            + x + "," + y + " lhs=" + interval
                            + " rhs=" + endpointDifference);
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException ex) {
            if (inTargetRegion(ex)) {
                throw new RuntimeException(
                        "[oracle:normal-known-quantile] valid inverse CDF failed", ex);
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires this probability to recover its
        // known quantile, 2. Deleting the solver failure without finding the
        // root would not satisfy that contract.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-known-quantile] metamorphic violation:"
                            + " known inverse quantile input=0.9772498680518209"
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-4, 4);
        int sd = data.consumeInt(1, 4);
        int halfSteps = data.consumeInt(-6, 6);
        double x = mean + sd * halfSteps / 2.0;

        NormalDistribution original = new NormalDistributionImpl(mean, sd);
        NormalDistribution scaled = new NormalDistributionImpl(2.0 * mean, 2.0 * sd);

        final double probability;
        final double originalQuantile;
        final double scaledQuantile;
        final double scaledProbability;
        try {
            probability = original.cumulativeProbability(x);
            if (!(probability > 0.001 && probability < 0.999)) {
                return;
            }
            originalQuantile = original.inverseCumulativeProbability(probability);
            scaledQuantile = scaled.inverseCumulativeProbability(probability);
            scaledProbability = scaled.cumulativeProbability(2.0 * x);
        } catch (Exception ex) {
            // Neither side of a relation can be checked unless all calls return.
            return;
        }

        // Scaling both the mean and standard deviation of a normal
        // distribution scales its quantiles by the same positive factor.
        // Comparing two real receivers catches a wrong finite inverse result
        // even if the original bracketing exception has been suppressed.
        if (Double.isNaN(originalQuantile) || Double.isNaN(scaledQuantile)
                || Math.abs(scaledQuantile - 2.0 * originalQuantile) > 1.0e-4) {
            throw new RuntimeException(
                    "[oracle:normal-scale-quantile] metamorphic violation:"
                            + " inverse-CDF scaling input=" + probability
                            + " lhs=" + scaledQuantile
                            + " rhs=" + (2.0 * originalQuantile));
        }

        // The same normal-distribution scaling contract independently
        // requires the CDF at the scaled observation to retain its probability.
        if (Double.isNaN(scaledProbability)
                || Math.abs(scaledProbability - probability) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-scale-cdf] metamorphic violation:"
                            + " CDF scaling input=" + x
                            + " lhs=" + scaledProbability
                            + " rhs=" + probability);
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // Exact receiver and probability from NormalDistributionTest.testMath280.
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException ex) {
            if (inTargetRegion(ex)) {
                throw new RuntimeException(
                        "[oracle:normal-test280] valid inverse CDF failed", ex);
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires this probability to recover 2.
        // Merely deleting the failing throw would not satisfy that contract.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-test280-value] metamorphic violation:"
                            + " known inverse quantile input=0.9772498680518209"
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int halfSteps = data.consumeInt(1, 6);
        double distance = sd * halfSteps / 2.0;
        double left = mean - distance;
        double right = mean + distance;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        final double leftProbability;
        final double rightProbability;
        final double leftQuantile;
        final double rightQuantile;
        final double reportedMass;
        try {
            leftProbability = normal.cumulativeProbability(left);
            rightProbability = normal.cumulativeProbability(right);
            if (!(leftProbability > 0.001 && leftProbability < 0.5
                    && rightProbability > 0.5 && rightProbability < 0.999)) {
                return;
            }
            leftQuantile = normal.inverseCumulativeProbability(leftProbability);
            rightQuantile = normal.inverseCumulativeProbability(rightProbability);
            reportedMass = normal.cumulativeProbability(left, right);
        } catch (Exception ex) {
            // A relation cannot be checked unless every participating call returns.
            return;
        }

        // A normal distribution is symmetric about its mean. Consequently,
        // inverse quantiles at reflected observations sum to twice the mean;
        // a throw-deleting patch that returns incorrect quantiles breaks this.
        double quantileSum = leftQuantile + rightQuantile;
        if (Double.isNaN(quantileSum)
                || Math.abs(quantileSum - 2.0 * mean) > 1.0e-4) {
            throw new RuntimeException(
                    "[oracle:normal-reflected-quantiles] metamorphic violation:"
                            + " reflected inverse quantiles input="
                            + leftProbability + "," + rightProbability
                            + " lhs=" + quantileSum + " rhs=" + (2.0 * mean));
        }

        // Normal symmetry also makes the mass between reflected endpoints
        // equal to one minus twice the lower-tail CDF. This independently
        // cross-checks the reported interval mass against a tail quantity.
        double independentMass = 1.0 - 2.0 * leftProbability;
        if (Double.isNaN(reportedMass)
                || Math.abs(reportedMass - independentMass) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-reflected-band-mass] metamorphic violation:"
                            + " symmetric interval mass input=" + left + "," + right
                            + " lhs=" + reportedMass + " rhs=" + independentMass);
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // Exact receiver and probability from NormalDistributionTest.testMath280.
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (IllegalArgumentException ex) {
            return;
        } catch (MathException ex) {
            boolean inTarget = false;
            for (StackTraceElement frame : ex.getStackTrace()) {
                String name = frame.getClassName();
                String method = frame.getMethodName();
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                        .equals(name)
                        && "inverseCumulativeProbability".equals(method))
                        || ("org.apache.commons.math.distribution.NormalDistributionImpl"
                        .equals(name)
                        && "inverseCumulativeProbability".equals(method))
                        || ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                        .equals(name)
                        && ("bracket".equals(method) || "solve".equals(method)))) {
                    inTarget = true;
                    break;
                }
            }
            if (inTarget) {
                throw new RuntimeException(
                        "[oracle:normal-seed-convergence] valid inverse CDF failed", ex);
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires the known probability to recover
        // quantile 2; merely deleting the bracketing failure would not suffice.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-seed-quantile] metamorphic violation: known inverse quantile"
                            + " input=0.9772498680518209 lhs=" + anchorQuantile
                            + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int halfSteps = data.consumeInt(-6, 6);
        double x = mean + sd * halfSteps / 2.0;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        try {
            double p = normal.cumulativeProbability(x);
            if (p > 0.001 && p < 0.999) {
                double quantile = normal.inverseCumulativeProbability(p);
                // The inverse-CDF contract requires inverseCDF(CDF(x)) to
                // recover an ordinary interior observation x.
                if (Double.isNaN(quantile) || Math.abs(quantile - x) > 1.0e-4) {
                    throw new RuntimeException(
                            "[oracle:normal-input-recovery] metamorphic violation:"
                                    + " inverseCDF(CDF(x)) input=" + x
                                    + " lhs=" + quantile + " rhs=" + x);
                }
            }
        } catch (MathException ex) {
            return;
        } catch (RuntimeException ex) {
            if (ex.getMessage() != null
                    && ex.getMessage().startsWith("[oracle:normal-input-recovery]")) {
                throw ex;
            }
            return;
        }

        int median = data.consumeInt(-4, 4);
        int scale = data.consumeInt(1, 4);
        int quarterSteps = data.consumeInt(-8, 8);
        int width = data.consumeInt(1, 4);
        double left = median + scale * quarterSteps / 4.0;
        double right = left + scale * width / 4.0;
        CauchyDistribution cauchy = new CauchyDistributionImpl(median, scale);
        CauchyDistribution twin = new CauchyDistributionImpl(median, scale);

        final double probability;
        final double quantile;
        final double independentlyReportedProbability;
        final double interval;
        final double endpointDifference;
        try {
            probability = cauchy.cumulativeProbability(left);
            if (!(probability > 0.0 && probability < 1.0)) {
                return;
            }
            quantile = cauchy.inverseCumulativeProbability(probability);
            independentlyReportedProbability = twin.cumulativeProbability(quantile);
            interval = cauchy.cumulativeProbability(left, right);
            endpointDifference =
                    twin.cumulativeProbability(right) - twin.cumulativeProbability(left);
        } catch (Exception ex) {
            // Neither consistency relation applies unless all calls return.
            return;
        }

        // The inverse-CDF contract says CDF(inverseCDF(p)) equals the interior
        // probability p. A separately constructed receiver supplies the CDF.
        if (Double.isNaN(independentlyReportedProbability)
                || Math.abs(independentlyReportedProbability - probability) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:cauchy-twin-probability] metamorphic violation:"
                            + " twin CDF of inverse quantile input=" + probability
                            + " lhs=" + independentlyReportedProbability
                            + " rhs=" + probability);
        }

        // The interval-CDF implementation defines its result as the difference
        // between endpoint CDFs. A twin recomputes those endpoints independently.
        if (Double.isNaN(interval) || Double.isNaN(endpointDifference)
                || Math.abs(interval - endpointDifference) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:cauchy-interval-recomputation] metamorphic violation:"
                            + " interval CDF input=" + left + "," + right
                            + " lhs=" + interval + " rhs=" + endpointDifference);
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorProbability = 0.9772498680518209;
        final double anchorQuantile;

        try {
            anchorQuantile = anchor.inverseCumulativeProbability(anchorProbability);
        } catch (IllegalArgumentException ex) {
            return;
        } catch (MathException ex) {
            for (StackTraceElement frame : ex.getStackTrace()) {
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                        .equals(frame.getClassName())
                        && "inverseCumulativeProbability".equals(frame.getMethodName()))
                        || ("org.apache.commons.math.distribution.NormalDistributionImpl"
                        .equals(frame.getClassName())
                        && "inverseCumulativeProbability".equals(frame.getMethodName()))
                        || ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                        .equals(frame.getClassName())
                        && ("bracket".equals(frame.getMethodName())
                            || "solve".equals(frame.getMethodName())))) {
                    throw new RuntimeException(
                            "[oracle:normal-anchor-partition] valid inverse CDF failed", ex);
                }
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires this probability to recover its
        // known quantile, 2. Deleting the bracketing throw without finding the
        // root would not satisfy that contract.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-anchor-partition-value] metamorphic violation:"
                            + " known inverse quantile input=" + anchorProbability
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int leftStep = data.consumeInt(-5, 1);
        int firstWidth = data.consumeInt(1, 3);
        int secondWidth = data.consumeInt(1, 3);

        double left = mean + sd * leftStep / 2.0;
        double middle = left + sd * firstWidth / 2.0;
        double right = middle + sd * secondWidth / 2.0;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        final double probability;
        final double quantile;
        final double whole;
        final double first;
        final double second;
        try {
            probability = normal.cumulativeProbability(middle);
            if (!(probability > 0.001 && probability < 0.999)) {
                return;
            }
            quantile = normal.inverseCumulativeProbability(probability);
            whole = normal.cumulativeProbability(left, right);
            first = normal.cumulativeProbability(left, quantile);
            second = normal.cumulativeProbability(quantile, right);
        } catch (Exception ex) {
            return;
        }

        // The interval-CDF implementation defines mass as the difference of
        // endpoint CDFs. Splitting an interval at its inverse-CDF quantile must
        // therefore preserve its total mass. This cross-check can detect a
        // wrong-but-finite quantile even when the anchor no longer throws.
        if (quantile >= left && quantile <= right
                && (Double.isNaN(whole) || Double.isNaN(first)
                    || Double.isNaN(second)
                    || Math.abs(whole - (first + second)) > 2.0e-5)) {
            throw new RuntimeException(
                    "[oracle:normal-quantile-partition] metamorphic violation:"
                            + " interval mass partition input=" + left + ","
                            + middle + "," + right + " lhs=" + whole
                            + " rhs=" + (first + second));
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
Check FAMILIES already covered by accepted harnesses: {normal-anchor, normal-anchor-failure, normal-explore-failure, normal-interval, normal-roundtrip}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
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
<details open><summary>▸ Output (~5,857 chars)</summary>

```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import org.apache.commons.math.MathException;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException ex) {
            if (inTargetRegion(ex)) {
                throw new RuntimeException(
                        "[oracle:normal-known-value] valid inverse CDF failed", ex);
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse CDF must recover the quantile whose CDF is the supplied
        // probability. Suppressing the bracketing failure without finding the
        // root would break this guarantee.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-known-value] metamorphic violation:"
                            + " known inverse quantile input=0.9772498680518209"
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-4, 4);
        int sd = data.consumeInt(1, 4);
        int halfSteps = data.consumeInt(1, 5);
        double distance = sd * halfSteps / 2.0;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        final double leftProbability;
        final double rightProbability;
        final double leftQuantile;
        final double rightQuantile;
        try {
            leftProbability = normal.cumulativeProbability(mean - distance);
            rightProbability = normal.cumulativeProbability(mean + distance);
            leftQuantile = normal.inverseCumulativeProbability(leftProbability);
            rightQuantile = normal.inverseCumulativeProbability(rightProbability);
        } catch (Exception ex) {
            return;
        }

        // A normal distribution is symmetric about its mean. Its CDFs at
        // reflected observations must be complementary, independently of
        // whether an inverse-CDF failure has been suppressed.
        double probabilitySum = leftProbability + rightProbability;
        if (Double.isNaN(probabilitySum)
                || Math.abs(probabilitySum - 1.0) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-reflection-probability] metamorphic violation:"
                            + " reflected CDFs input=" + (mean - distance)
                            + "," + (mean + distance)
                            + " lhs=" + probabilitySum + " rhs=1.0");
        }

        // The same symmetry requires the two inverse quantiles to be
        // reflections about the mean; returning a wrong finite root breaks it.
        double quantileSum = leftQuantile + rightQuantile;
        if (Double.isNaN(quantileSum)
                || Math.abs(quantileSum - 2.0 * mean) > 1.0e-4) {
            throw new RuntimeException(
                    "[oracle:normal-reflection-quantile] metamorphic violation:"
                            + " reflected inverse quantiles input="
                            + leftProbability + "," + rightProbability
                            + " lhs=" + quantileSum + " rhs=" + (2.0 * mean));
        }

        // Exercise a different real receiver's domain bounds, initial-domain
        // estimate, bracketing and solver path.
        int median = data.consumeInt(-4, 4);
        int scale = data.consumeInt(1, 4);
        int quarterSteps = data.consumeInt(-7, 7);
        double observation = median + scale * quarterSteps / 4.0;
        CauchyDistribution cauchy = new CauchyDistributionImpl(median, scale);
        CauchyDistribution twin = new CauchyDistributionImpl(median, scale);

        final double probability;
        final double quantile;
        final double twinProbability;
        try {
            probability = cauchy.cumulativeProbability(observation);
            quantile = cauchy.inverseCumulativeProbability(probability);
            twinProbability = twin.cumulativeProbability(quantile);
        } catch (Exception ex) {
            return;
        }

        // By the inverse-CDF contract, a second identically constructed
        // distribution must assign the returned quantile the input probability.
        if (Double.isNaN(twinProbability)
                || Math.abs(twinProbability - probability) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:cauchy-twin-inverse] metamorphic violation:"
                            + " twin CDF of inverse quantile input=" + probability
                            + " lhs=" + twinProbability + " rhs=" + probability);
        }
    }

    private static boolean inTargetRegion(MathException ex) {
        for (StackTraceElement frame : ex.getStackTrace()) {
            String name = frame.getClassName();
            String method = frame.getMethodName();
            if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                    .equals(name)
                    || "org.apache.commons.math.distribution.NormalDistributionImpl"
                    .equals(name))
                    && "inverseCumulativeProbability".equals(method)) {
                return true;
            }
            if ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                    .equals(name)
                    && ("bracket".equals(method) || "solve".equals(method))) {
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
- trigger: java.lang.RuntimeException: [oracle:normal-known-value] valid inverse CDF failed

---
## [8] 🧠 LLM call — **harness generation** — model `gpt-6-sol`
<details><summary>▸ Prompt (2 message(s), ~62,399 chars, 1 new)</summary>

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
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException ex) {
            for (StackTraceElement frame : ex.getStackTrace()) {
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                        .equals(frame.getClassName())
                        || "org.apache.commons.math.distribution.NormalDistributionImpl"
                        .equals(frame.getClassName()))
                        && "inverseCumulativeProbability".equals(frame.getMethodName())) {
                    throw new RuntimeException(
                            "[oracle:normal-anchor] valid inverse CDF failed", ex);
                }
                if ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                        .equals(frame.getClassName())
                        && "bracket".equals(frame.getMethodName())) {
                    throw new RuntimeException(
                            "[oracle:normal-anchor] valid inverse CDF failed", ex);
                }
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires this known probability to recover
        // quantile 2; merely suppressing the bracketing throw would not suffice.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-anchor-value] metamorphic violation:"
                            + " known inverse quantile input=0.9772498680518209"
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int step = data.consumeInt(-2, 2);
        int width = data.consumeInt(1, 3);
        double x = mean + sd * step;
        double y = x + sd * width;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        final double p;
        final double quantile;
        final double recovered;
        final double interval;
        final double endpointDifference;
        try {
            p = normal.cumulativeProbability(x);
            if (!(p > 0.001 && p < 0.999)) {
                return;
            }
            quantile = normal.inverseCumulativeProbability(p);
            recovered = normal.cumulativeProbability(quantile);
            interval = normal.cumulativeProbability(x, y);
            endpointDifference =
                    normal.cumulativeProbability(y) - normal.cumulativeProbability(x);
        } catch (MathException ex) {
            for (StackTraceElement frame : ex.getStackTrace()) {
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                        .equals(frame.getClassName())
                        || "org.apache.commons.math.distribution.NormalDistributionImpl"
                        .equals(frame.getClassName()))
                        && "inverseCumulativeProbability".equals(frame.getMethodName())) {
                    throw new RuntimeException(
                            "[oracle:normal-explore] valid inverse CDF failed", ex);
                }
                if ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                        .equals(frame.getClassName())
                        && "bracket".equals(frame.getMethodName())) {
                    throw new RuntimeException(
                            "[oracle:normal-explore] valid inverse CDF failed", ex);
                }
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The documented inverse-CDF relation requires CDF(inverseCDF(p)) = p
        // for these interior probabilities; a throw-deleting patch returning a
        // wrong quantile violates it.
        if (Double.isNaN(recovered) || Math.abs(recovered - p) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-roundtrip] metamorphic violation:"
                            + " CDF(inverseCDF(p)) input=" + p
                            + " lhs=" + recovered + " rhs=" + p);
        }

        // The interval-CDF implementation defines its result as the difference
        // of its endpoint CDFs. Both computations must therefore agree.
        if (Double.isNaN(interval) || Double.isNaN(endpointDifference)
                || Math.abs(interval - endpointDifference) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-interval] metamorphic violation:"
                            + " interval CDF versus endpoint difference input="
                            + x + "," + y + " lhs=" + interval
                            + " rhs=" + endpointDifference);
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException ex) {
            if (inTargetRegion(ex)) {
                throw new RuntimeException(
                        "[oracle:normal-known-quantile] valid inverse CDF failed", ex);
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires this probability to recover its
        // known quantile, 2. Deleting the solver failure without finding the
        // root would not satisfy that contract.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-known-quantile] metamorphic violation:"
                            + " known inverse quantile input=0.9772498680518209"
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-4, 4);
        int sd = data.consumeInt(1, 4);
        int halfSteps = data.consumeInt(-6, 6);
        double x = mean + sd * halfSteps / 2.0;

        NormalDistribution original = new NormalDistributionImpl(mean, sd);
        NormalDistribution scaled = new NormalDistributionImpl(2.0 * mean, 2.0 * sd);

        final double probability;
        final double originalQuantile;
        final double scaledQuantile;
        final double scaledProbability;
        try {
            probability = original.cumulativeProbability(x);
            if (!(probability > 0.001 && probability < 0.999)) {
                return;
            }
            originalQuantile = original.inverseCumulativeProbability(probability);
            scaledQuantile = scaled.inverseCumulativeProbability(probability);
            scaledProbability = scaled.cumulativeProbability(2.0 * x);
        } catch (Exception ex) {
            // Neither side of a relation can be checked unless all calls return.
            return;
        }

        // Scaling both the mean and standard deviation of a normal
        // distribution scales its quantiles by the same positive factor.
        // Comparing two real receivers catches a wrong finite inverse result
        // even if the original bracketing exception has been suppressed.
        if (Double.isNaN(originalQuantile) || Double.isNaN(scaledQuantile)
                || Math.abs(scaledQuantile - 2.0 * originalQuantile) > 1.0e-4) {
            throw new RuntimeException(
                    "[oracle:normal-scale-quantile] metamorphic violation:"
                            + " inverse-CDF scaling input=" + probability
                            + " lhs=" + scaledQuantile
                            + " rhs=" + (2.0 * originalQuantile));
        }

        // The same normal-distribution scaling contract independently
        // requires the CDF at the scaled observation to retain its probability.
        if (Double.isNaN(scaledProbability)
                || Math.abs(scaledProbability - probability) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-scale-cdf] metamorphic violation:"
                            + " CDF scaling input=" + x
                            + " lhs=" + scaledProbability
                            + " rhs=" + probability);
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // Exact receiver and probability from NormalDistributionTest.testMath280.
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException ex) {
            if (inTargetRegion(ex)) {
                throw new RuntimeException(
                        "[oracle:normal-test280] valid inverse CDF failed", ex);
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires this probability to recover 2.
        // Merely deleting the failing throw would not satisfy that contract.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-test280-value] metamorphic violation:"
                            + " known inverse quantile input=0.9772498680518209"
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int halfSteps = data.consumeInt(1, 6);
        double distance = sd * halfSteps / 2.0;
        double left = mean - distance;
        double right = mean + distance;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        final double leftProbability;
        final double rightProbability;
        final double leftQuantile;
        final double rightQuantile;
        final double reportedMass;
        try {
            leftProbability = normal.cumulativeProbability(left);
            rightProbability = normal.cumulativeProbability(right);
            if (!(leftProbability > 0.001 && leftProbability < 0.5
                    && rightProbability > 0.5 && rightProbability < 0.999)) {
                return;
            }
            leftQuantile = normal.inverseCumulativeProbability(leftProbability);
            rightQuantile = normal.inverseCumulativeProbability(rightProbability);
            reportedMass = normal.cumulativeProbability(left, right);
        } catch (Exception ex) {
            // A relation cannot be checked unless every participating call returns.
            return;
        }

        // A normal distribution is symmetric about its mean. Consequently,
        // inverse quantiles at reflected observations sum to twice the mean;
        // a throw-deleting patch that returns incorrect quantiles breaks this.
        double quantileSum = leftQuantile + rightQuantile;
        if (Double.isNaN(quantileSum)
                || Math.abs(quantileSum - 2.0 * mean) > 1.0e-4) {
            throw new RuntimeException(
                    "[oracle:normal-reflected-quantiles] metamorphic violation:"
                            + " reflected inverse quantiles input="
                            + leftProbability + "," + rightProbability
                            + " lhs=" + quantileSum + " rhs=" + (2.0 * mean));
        }

        // Normal symmetry also makes the mass between reflected endpoints
        // equal to one minus twice the lower-tail CDF. This independently
        // cross-checks the reported interval mass against a tail quantity.
        double independentMass = 1.0 - 2.0 * leftProbability;
        if (Double.isNaN(reportedMass)
                || Math.abs(reportedMass - independentMass) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-reflected-band-mass] metamorphic violation:"
                            + " symmetric interval mass input=" + left + "," + right
                            + " lhs=" + reportedMass + " rhs=" + independentMass);
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // Exact receiver and probability from NormalDistributionTest.testMath280.
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (IllegalArgumentException ex) {
            return;
        } catch (MathException ex) {
            boolean inTarget = false;
            for (StackTraceElement frame : ex.getStackTrace()) {
                String name = frame.getClassName();
                String method = frame.getMethodName();
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                        .equals(name)
                        && "inverseCumulativeProbability".equals(method))
                        || ("org.apache.commons.math.distribution.NormalDistributionImpl"
                        .equals(name)
                        && "inverseCumulativeProbability".equals(method))
                        || ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                        .equals(name)
                        && ("bracket".equals(method) || "solve".equals(method)))) {
                    inTarget = true;
                    break;
                }
            }
            if (inTarget) {
                throw new RuntimeException(
                        "[oracle:normal-seed-convergence] valid inverse CDF failed", ex);
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires the known probability to recover
        // quantile 2; merely deleting the bracketing failure would not suffice.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-seed-quantile] metamorphic violation: known inverse quantile"
                            + " input=0.9772498680518209 lhs=" + anchorQuantile
                            + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int halfSteps = data.consumeInt(-6, 6);
        double x = mean + sd * halfSteps / 2.0;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        try {
            double p = normal.cumulativeProbability(x);
            if (p > 0.001 && p < 0.999) {
                double quantile = normal.inverseCumulativeProbability(p);
                // The inverse-CDF contract requires inverseCDF(CDF(x)) to
                // recover an ordinary interior observation x.
                if (Double.isNaN(quantile) || Math.abs(quantile - x) > 1.0e-4) {
                    throw new RuntimeException(
                            "[oracle:normal-input-recovery] metamorphic violation:"
                                    + " inverseCDF(CDF(x)) input=" + x
                                    + " lhs=" + quantile + " rhs=" + x);
                }
            }
        } catch (MathException ex) {
            return;
        } catch (RuntimeException ex) {
            if (ex.getMessage() != null
                    && ex.getMessage().startsWith("[oracle:normal-input-recovery]")) {
                throw ex;
            }
            return;
        }

        int median = data.consumeInt(-4, 4);
        int scale = data.consumeInt(1, 4);
        int quarterSteps = data.consumeInt(-8, 8);
        int width = data.consumeInt(1, 4);
        double left = median + scale * quarterSteps / 4.0;
        double right = left + scale * width / 4.0;
        CauchyDistribution cauchy = new CauchyDistributionImpl(median, scale);
        CauchyDistribution twin = new CauchyDistributionImpl(median, scale);

        final double probability;
        final double quantile;
        final double independentlyReportedProbability;
        final double interval;
        final double endpointDifference;
        try {
            probability = cauchy.cumulativeProbability(left);
            if (!(probability > 0.0 && probability < 1.0)) {
                return;
            }
            quantile = cauchy.inverseCumulativeProbability(probability);
            independentlyReportedProbability = twin.cumulativeProbability(quantile);
            interval = cauchy.cumulativeProbability(left, right);
            endpointDifference =
                    twin.cumulativeProbability(right) - twin.cumulativeProbability(left);
        } catch (Exception ex) {
            // Neither consistency relation applies unless all calls return.
            return;
        }

        // The inverse-CDF contract says CDF(inverseCDF(p)) equals the interior
        // probability p. A separately constructed receiver supplies the CDF.
        if (Double.isNaN(independentlyReportedProbability)
                || Math.abs(independentlyReportedProbability - probability) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:cauchy-twin-probability] metamorphic violation:"
                            + " twin CDF of inverse quantile input=" + probability
                            + " lhs=" + independentlyReportedProbability
                            + " rhs=" + probability);
        }

        // The interval-CDF implementation defines its result as the difference
        // between endpoint CDFs. A twin recomputes those endpoints independently.
        if (Double.isNaN(interval) || Double.isNaN(endpointDifference)
                || Math.abs(interval - endpointDifference) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:cauchy-interval-recomputation] metamorphic violation:"
                            + " interval CDF input=" + left + "," + right
                            + " lhs=" + interval + " rhs=" + endpointDifference);
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorProbability = 0.9772498680518209;
        final double anchorQuantile;

        try {
            anchorQuantile = anchor.inverseCumulativeProbability(anchorProbability);
        } catch (IllegalArgumentException ex) {
            return;
        } catch (MathException ex) {
            for (StackTraceElement frame : ex.getStackTrace()) {
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                        .equals(frame.getClassName())
                        && "inverseCumulativeProbability".equals(frame.getMethodName()))
                        || ("org.apache.commons.math.distribution.NormalDistributionImpl"
                        .equals(frame.getClassName())
                        && "inverseCumulativeProbability".equals(frame.getMethodName()))
                        || ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                        .equals(frame.getClassName())
                        && ("bracket".equals(frame.getMethodName())
                            || "solve".equals(frame.getMethodName())))) {
                    throw new RuntimeException(
                            "[oracle:normal-anchor-partition] valid inverse CDF failed", ex);
                }
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires this probability to recover its
        // known quantile, 2. Deleting the bracketing throw without finding the
        // root would not satisfy that contract.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-anchor-partition-value] metamorphic violation:"
                            + " known inverse quantile input=" + anchorProbability
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int leftStep = data.consumeInt(-5, 1);
        int firstWidth = data.consumeInt(1, 3);
        int secondWidth = data.consumeInt(1, 3);

        double left = mean + sd * leftStep / 2.0;
        double middle = left + sd * firstWidth / 2.0;
        double right = middle + sd * secondWidth / 2.0;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        final double probability;
        final double quantile;
        final double whole;
        final double first;
        final double second;
        try {
            probability = normal.cumulativeProbability(middle);
            if (!(probability > 0.001 && probability < 0.999)) {
                return;
            }
            quantile = normal.inverseCumulativeProbability(probability);
            whole = normal.cumulativeProbability(left, right);
            first = normal.cumulativeProbability(left, quantile);
            second = normal.cumulativeProbability(quantile, right);
        } catch (Exception ex) {
            return;
        }

        // The interval-CDF implementation defines mass as the difference of
        // endpoint CDFs. Splitting an interval at its inverse-CDF quantile must
        // therefore preserve its total mass. This cross-check can detect a
        // wrong-but-finite quantile even when the anchor no longer throws.
        if (quantile >= left && quantile <= right
                && (Double.isNaN(whole) || Double.isNaN(first)
                    || Double.isNaN(second)
                    || Math.abs(whole - (first + second)) > 2.0e-5)) {
            throw new RuntimeException(
                    "[oracle:normal-quantile-partition] metamorphic violation:"
                            + " interval mass partition input=" + left + ","
                            + middle + "," + right + " lhs=" + whole
                            + " rhs=" + (first + second));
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
Check FAMILIES already covered by accepted harnesses: {cauchy-twin-inverse, normal-anchor, normal-anchor-failure, normal-explore-failure, normal-interval, normal-known-value, normal-reflection-probability, normal-reflection-quantile, normal-roundtrip}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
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
<details open><summary>▸ Output (~4,827 chars)</summary>

```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import org.apache.commons.math.MathException;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        try {
            double quantile = anchor.inverseCumulativeProbability(0.9772498680518209);
            // An inverse CDF must recover the known quantile 2 for this
            // probability. Deleting the bracketing failure without finding
            // the root would violate that guarantee.
            if (Double.isNaN(quantile) || Math.abs(quantile - 2.0) > 1.0e-5) {
                throw new RuntimeException(
                        "[oracle:normal-seed-recovery] metamorphic violation:"
                        + " known inverse quantile input=0.9772498680518209"
                        + " lhs=" + quantile + " rhs=2.0");
            }
        } catch (IllegalArgumentException ex) {
            return;
        } catch (MathException ex) {
            if (inTargetRegion(ex)) {
                throw new RuntimeException(
                        "[oracle:normal-seed-recovery] valid inverse CDF failed", ex);
            }
            return;
        } catch (RuntimeException ex) {
            if (ex.getMessage() != null
                    && ex.getMessage().startsWith("[oracle:normal-seed-recovery]")) {
                throw ex;
            }
            return;
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int step = data.consumeInt(-4, 4);
        int shift = data.consumeInt(-4, 4);
        double x = mean + sd * step / 2.0;

        NormalDistribution original = new NormalDistributionImpl(mean, sd);
        NormalDistribution twin = new NormalDistributionImpl(mean, sd);
        NormalDistribution shifted = new NormalDistributionImpl(mean + shift, sd);

        final double probability;
        final double quantile;
        final double twinQuantile;
        final double shiftedQuantile;
        try {
            probability = original.cumulativeProbability(x);
            if (!(probability > 0.001 && probability < 0.999)) {
                return;
            }
            quantile = original.inverseCumulativeProbability(probability);
            twinQuantile = twin.inverseCumulativeProbability(probability);
            shiftedQuantile = shifted.inverseCumulativeProbability(probability);
        } catch (Exception ex) {
            // A consistency relation cannot be checked unless every call returns.
            return;
        }

        // Identically constructed distributions have the same inverse CDF.
        // This independently recomputes the reported quantile on a fresh object.
        if (Double.isNaN(quantile) || Double.isNaN(twinQuantile)
                || Math.abs(quantile - twinQuantile) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-twin-quantile] metamorphic violation:"
                    + " identical distributions input=" + probability
                    + " lhs=" + quantile + " rhs=" + twinQuantile);
        }

        // Translating a normal distribution's mean translates every inverse
        // quantile by the same amount. A wrong-but-finite replacement for the
        // failing solver operation can violate this relation without throwing.
        double expectedShifted = quantile + shift;
        if (Double.isNaN(shiftedQuantile)
                || Math.abs(shiftedQuantile - expectedShifted) > 1.0e-4) {
            throw new RuntimeException(
                    "[oracle:normal-translation] metamorphic violation:"
                    + " inverse-CDF translation input=" + probability
                    + ",shift=" + shift
                    + " lhs=" + shiftedQuantile + " rhs=" + expectedShifted);
        }
    }

    private static boolean inTargetRegion(MathException ex) {
        for (StackTraceElement frame : ex.getStackTrace()) {
            String name = frame.getClassName();
            String method = frame.getMethodName();
            if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                    .equals(name)
                    || "org.apache.commons.math.distribution.NormalDistributionImpl"
                    .equals(name))
                    && "inverseCumulativeProbability".equals(method)) {
                return true;
            }
            if ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                    .equals(name)
                    && ("bracket".equals(method) || "solve".equals(method))) {
                return true;
            }
        }
        return false;
    }
}
```

</details>

---
## [9] ⚙️ harness-attempt · `attempt_003`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.RuntimeException: [oracle:normal-seed-recovery] valid inverse CDF failed

---
## [10] 🧠 LLM call — **harness generation** — model `gpt-6-sol`
<details><summary>▸ Prompt (2 message(s), ~62,463 chars, 1 new)</summary>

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
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException ex) {
            for (StackTraceElement frame : ex.getStackTrace()) {
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                        .equals(frame.getClassName())
                        || "org.apache.commons.math.distribution.NormalDistributionImpl"
                        .equals(frame.getClassName()))
                        && "inverseCumulativeProbability".equals(frame.getMethodName())) {
                    throw new RuntimeException(
                            "[oracle:normal-anchor] valid inverse CDF failed", ex);
                }
                if ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                        .equals(frame.getClassName())
                        && "bracket".equals(frame.getMethodName())) {
                    throw new RuntimeException(
                            "[oracle:normal-anchor] valid inverse CDF failed", ex);
                }
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires this known probability to recover
        // quantile 2; merely suppressing the bracketing throw would not suffice.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-anchor-value] metamorphic violation:"
                            + " known inverse quantile input=0.9772498680518209"
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int step = data.consumeInt(-2, 2);
        int width = data.consumeInt(1, 3);
        double x = mean + sd * step;
        double y = x + sd * width;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        final double p;
        final double quantile;
        final double recovered;
        final double interval;
        final double endpointDifference;
        try {
            p = normal.cumulativeProbability(x);
            if (!(p > 0.001 && p < 0.999)) {
                return;
            }
            quantile = normal.inverseCumulativeProbability(p);
            recovered = normal.cumulativeProbability(quantile);
            interval = normal.cumulativeProbability(x, y);
            endpointDifference =
                    normal.cumulativeProbability(y) - normal.cumulativeProbability(x);
        } catch (MathException ex) {
            for (StackTraceElement frame : ex.getStackTrace()) {
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                        .equals(frame.getClassName())
                        || "org.apache.commons.math.distribution.NormalDistributionImpl"
                        .equals(frame.getClassName()))
                        && "inverseCumulativeProbability".equals(frame.getMethodName())) {
                    throw new RuntimeException(
                            "[oracle:normal-explore] valid inverse CDF failed", ex);
                }
                if ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                        .equals(frame.getClassName())
                        && "bracket".equals(frame.getMethodName())) {
                    throw new RuntimeException(
                            "[oracle:normal-explore] valid inverse CDF failed", ex);
                }
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The documented inverse-CDF relation requires CDF(inverseCDF(p)) = p
        // for these interior probabilities; a throw-deleting patch returning a
        // wrong quantile violates it.
        if (Double.isNaN(recovered) || Math.abs(recovered - p) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-roundtrip] metamorphic violation:"
                            + " CDF(inverseCDF(p)) input=" + p
                            + " lhs=" + recovered + " rhs=" + p);
        }

        // The interval-CDF implementation defines its result as the difference
        // of its endpoint CDFs. Both computations must therefore agree.
        if (Double.isNaN(interval) || Double.isNaN(endpointDifference)
                || Math.abs(interval - endpointDifference) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-interval] metamorphic violation:"
                            + " interval CDF versus endpoint difference input="
                            + x + "," + y + " lhs=" + interval
                            + " rhs=" + endpointDifference);
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException ex) {
            if (inTargetRegion(ex)) {
                throw new RuntimeException(
                        "[oracle:normal-known-quantile] valid inverse CDF failed", ex);
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires this probability to recover its
        // known quantile, 2. Deleting the solver failure without finding the
        // root would not satisfy that contract.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-known-quantile] metamorphic violation:"
                            + " known inverse quantile input=0.9772498680518209"
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-4, 4);
        int sd = data.consumeInt(1, 4);
        int halfSteps = data.consumeInt(-6, 6);
        double x = mean + sd * halfSteps / 2.0;

        NormalDistribution original = new NormalDistributionImpl(mean, sd);
        NormalDistribution scaled = new NormalDistributionImpl(2.0 * mean, 2.0 * sd);

        final double probability;
        final double originalQuantile;
        final double scaledQuantile;
        final double scaledProbability;
        try {
            probability = original.cumulativeProbability(x);
            if (!(probability > 0.001 && probability < 0.999)) {
                return;
            }
            originalQuantile = original.inverseCumulativeProbability(probability);
            scaledQuantile = scaled.inverseCumulativeProbability(probability);
            scaledProbability = scaled.cumulativeProbability(2.0 * x);
        } catch (Exception ex) {
            // Neither side of a relation can be checked unless all calls return.
            return;
        }

        // Scaling both the mean and standard deviation of a normal
        // distribution scales its quantiles by the same positive factor.
        // Comparing two real receivers catches a wrong finite inverse result
        // even if the original bracketing exception has been suppressed.
        if (Double.isNaN(originalQuantile) || Double.isNaN(scaledQuantile)
                || Math.abs(scaledQuantile - 2.0 * originalQuantile) > 1.0e-4) {
            throw new RuntimeException(
                    "[oracle:normal-scale-quantile] metamorphic violation:"
                            + " inverse-CDF scaling input=" + probability
                            + " lhs=" + scaledQuantile
                            + " rhs=" + (2.0 * originalQuantile));
        }

        // The same normal-distribution scaling contract independently
        // requires the CDF at the scaled observation to retain its probability.
        if (Double.isNaN(scaledProbability)
                || Math.abs(scaledProbability - probability) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-scale-cdf] metamorphic violation:"
                            + " CDF scaling input=" + x
                            + " lhs=" + scaledProbability
                            + " rhs=" + probability);
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // Exact receiver and probability from NormalDistributionTest.testMath280.
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException ex) {
            if (inTargetRegion(ex)) {
                throw new RuntimeException(
                        "[oracle:normal-test280] valid inverse CDF failed", ex);
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires this probability to recover 2.
        // Merely deleting the failing throw would not satisfy that contract.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-test280-value] metamorphic violation:"
                            + " known inverse quantile input=0.9772498680518209"
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int halfSteps = data.consumeInt(1, 6);
        double distance = sd * halfSteps / 2.0;
        double left = mean - distance;
        double right = mean + distance;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        final double leftProbability;
        final double rightProbability;
        final double leftQuantile;
        final double rightQuantile;
        final double reportedMass;
        try {
            leftProbability = normal.cumulativeProbability(left);
            rightProbability = normal.cumulativeProbability(right);
            if (!(leftProbability > 0.001 && leftProbability < 0.5
                    && rightProbability > 0.5 && rightProbability < 0.999)) {
                return;
            }
            leftQuantile = normal.inverseCumulativeProbability(leftProbability);
            rightQuantile = normal.inverseCumulativeProbability(rightProbability);
            reportedMass = normal.cumulativeProbability(left, right);
        } catch (Exception ex) {
            // A relation cannot be checked unless every participating call returns.
            return;
        }

        // A normal distribution is symmetric about its mean. Consequently,
        // inverse quantiles at reflected observations sum to twice the mean;
        // a throw-deleting patch that returns incorrect quantiles breaks this.
        double quantileSum = leftQuantile + rightQuantile;
        if (Double.isNaN(quantileSum)
                || Math.abs(quantileSum - 2.0 * mean) > 1.0e-4) {
            throw new RuntimeException(
                    "[oracle:normal-reflected-quantiles] metamorphic violation:"
                            + " reflected inverse quantiles input="
                            + leftProbability + "," + rightProbability
                            + " lhs=" + quantileSum + " rhs=" + (2.0 * mean));
        }

        // Normal symmetry also makes the mass between reflected endpoints
        // equal to one minus twice the lower-tail CDF. This independently
        // cross-checks the reported interval mass against a tail quantity.
        double independentMass = 1.0 - 2.0 * leftProbability;
        if (Double.isNaN(reportedMass)
                || Math.abs(reportedMass - independentMass) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-reflected-band-mass] metamorphic violation:"
                            + " symmetric interval mass input=" + left + "," + right
                            + " lhs=" + reportedMass + " rhs=" + independentMass);
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // Exact receiver and probability from NormalDistributionTest.testMath280.
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (IllegalArgumentException ex) {
            return;
        } catch (MathException ex) {
            boolean inTarget = false;
            for (StackTraceElement frame : ex.getStackTrace()) {
                String name = frame.getClassName();
                String method = frame.getMethodName();
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                        .equals(name)
                        && "inverseCumulativeProbability".equals(method))
                        || ("org.apache.commons.math.distribution.NormalDistributionImpl"
                        .equals(name)
                        && "inverseCumulativeProbability".equals(method))
                        || ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                        .equals(name)
                        && ("bracket".equals(method) || "solve".equals(method)))) {
                    inTarget = true;
                    break;
                }
            }
            if (inTarget) {
                throw new RuntimeException(
                        "[oracle:normal-seed-convergence] valid inverse CDF failed", ex);
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires the known probability to recover
        // quantile 2; merely deleting the bracketing failure would not suffice.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-seed-quantile] metamorphic violation: known inverse quantile"
                            + " input=0.9772498680518209 lhs=" + anchorQuantile
                            + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int halfSteps = data.consumeInt(-6, 6);
        double x = mean + sd * halfSteps / 2.0;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        try {
            double p = normal.cumulativeProbability(x);
            if (p > 0.001 && p < 0.999) {
                double quantile = normal.inverseCumulativeProbability(p);
                // The inverse-CDF contract requires inverseCDF(CDF(x)) to
                // recover an ordinary interior observation x.
                if (Double.isNaN(quantile) || Math.abs(quantile - x) > 1.0e-4) {
                    throw new RuntimeException(
                            "[oracle:normal-input-recovery] metamorphic violation:"
                                    + " inverseCDF(CDF(x)) input=" + x
                                    + " lhs=" + quantile + " rhs=" + x);
                }
            }
        } catch (MathException ex) {
            return;
        } catch (RuntimeException ex) {
            if (ex.getMessage() != null
                    && ex.getMessage().startsWith("[oracle:normal-input-recovery]")) {
                throw ex;
            }
            return;
        }

        int median = data.consumeInt(-4, 4);
        int scale = data.consumeInt(1, 4);
        int quarterSteps = data.consumeInt(-8, 8);
        int width = data.consumeInt(1, 4);
        double left = median + scale * quarterSteps / 4.0;
        double right = left + scale * width / 4.0;
        CauchyDistribution cauchy = new CauchyDistributionImpl(median, scale);
        CauchyDistribution twin = new CauchyDistributionImpl(median, scale);

        final double probability;
        final double quantile;
        final double independentlyReportedProbability;
        final double interval;
        final double endpointDifference;
        try {
            probability = cauchy.cumulativeProbability(left);
            if (!(probability > 0.0 && probability < 1.0)) {
                return;
            }
            quantile = cauchy.inverseCumulativeProbability(probability);
            independentlyReportedProbability = twin.cumulativeProbability(quantile);
            interval = cauchy.cumulativeProbability(left, right);
            endpointDifference =
                    twin.cumulativeProbability(right) - twin.cumulativeProbability(left);
        } catch (Exception ex) {
            // Neither consistency relation applies unless all calls return.
            return;
        }

        // The inverse-CDF contract says CDF(inverseCDF(p)) equals the interior
        // probability p. A separately constructed receiver supplies the CDF.
        if (Double.isNaN(independentlyReportedProbability)
                || Math.abs(independentlyReportedProbability - probability) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:cauchy-twin-probability] metamorphic violation:"
                            + " twin CDF of inverse quantile input=" + probability
                            + " lhs=" + independentlyReportedProbability
                            + " rhs=" + probability);
        }

        // The interval-CDF implementation defines its result as the difference
        // between endpoint CDFs. A twin recomputes those endpoints independently.
        if (Double.isNaN(interval) || Double.isNaN(endpointDifference)
                || Math.abs(interval - endpointDifference) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:cauchy-interval-recomputation] metamorphic violation:"
                            + " interval CDF input=" + left + "," + right
                            + " lhs=" + interval + " rhs=" + endpointDifference);
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorProbability = 0.9772498680518209;
        final double anchorQuantile;

        try {
            anchorQuantile = anchor.inverseCumulativeProbability(anchorProbability);
        } catch (IllegalArgumentException ex) {
            return;
        } catch (MathException ex) {
            for (StackTraceElement frame : ex.getStackTrace()) {
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                        .equals(frame.getClassName())
                        && "inverseCumulativeProbability".equals(frame.getMethodName()))
                        || ("org.apache.commons.math.distribution.NormalDistributionImpl"
                        .equals(frame.getClassName())
                        && "inverseCumulativeProbability".equals(frame.getMethodName()))
                        || ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                        .equals(frame.getClassName())
                        && ("bracket".equals(frame.getMethodName())
                            || "solve".equals(frame.getMethodName())))) {
                    throw new RuntimeException(
                            "[oracle:normal-anchor-partition] valid inverse CDF failed", ex);
                }
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires this probability to recover its
        // known quantile, 2. Deleting the bracketing throw without finding the
        // root would not satisfy that contract.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-anchor-partition-value] metamorphic violation:"
                            + " known inverse quantile input=" + anchorProbability
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int leftStep = data.consumeInt(-5, 1);
        int firstWidth = data.consumeInt(1, 3);
        int secondWidth = data.consumeInt(1, 3);

        double left = mean + sd * leftStep / 2.0;
        double middle = left + sd * firstWidth / 2.0;
        double right = middle + sd * secondWidth / 2.0;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        final double probability;
        final double quantile;
        final double whole;
        final double first;
        final double second;
        try {
            probability = normal.cumulativeProbability(middle);
            if (!(probability > 0.001 && probability < 0.999)) {
                return;
            }
            quantile = normal.inverseCumulativeProbability(probability);
            whole = normal.cumulativeProbability(left, right);
            first = normal.cumulativeProbability(left, quantile);
            second = normal.cumulativeProbability(quantile, right);
        } catch (Exception ex) {
            return;
        }

        // The interval-CDF implementation defines mass as the difference of
        // endpoint CDFs. Splitting an interval at its inverse-CDF quantile must
        // therefore preserve its total mass. This cross-check can detect a
        // wrong-but-finite quantile even when the anchor no longer throws.
        if (quantile >= left && quantile <= right
                && (Double.isNaN(whole) || Double.isNaN(first)
                    || Double.isNaN(second)
                    || Math.abs(whole - (first + second)) > 2.0e-5)) {
            throw new RuntimeException(
                    "[oracle:normal-quantile-partition] metamorphic violation:"
                            + " interval mass partition input=" + left + ","
                            + middle + "," + right + " lhs=" + whole
                            + " rhs=" + (first + second));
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
Check FAMILIES already covered by accepted harnesses: {cauchy-twin-inverse, normal-anchor, normal-anchor-failure, normal-explore-failure, normal-interval, normal-known-value, normal-reflection-probability, normal-reflection-quantile, normal-roundtrip, normal-seed-recovery, normal-translation, normal-twin-quantile}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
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
<details open><summary>▸ Output (~5,084 chars)</summary>

```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import org.apache.commons.math.MathException;

public class FuzzHarness {
    public static void fuzzerTestOneInput(FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException ex) {
            if (inTargetRegion(ex)) {
                throw new RuntimeException(
                        "[oracle:normal-test280-convergence] valid inverse CDF failed", ex);
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires this known probability to recover
        // quantile 2. Suppressing the bracketing failure without finding the
        // root would violate that contract.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-test280-quantile] metamorphic violation:"
                            + " known inverse quantile input=0.9772498680518209"
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int halfSteps = data.consumeInt(1, 6);
        double distance = sd * halfSteps / 2.0;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        final double leftProbability;
        final double rightProbability;
        try {
            leftProbability = normal.cumulativeProbability(mean - distance);
            rightProbability = normal.cumulativeProbability(mean + distance);
        } catch (Exception ex) {
            return;
        }

        // A normal distribution is symmetric about its mean: the CDFs at
        // equally distant observations on opposite sides sum to one. This
        // checks the real CDF independently of the inverse-CDF result.
        double probabilitySum = leftProbability + rightProbability;
        if (Double.isNaN(probabilitySum)
                || Math.abs(probabilitySum - 1.0) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-cdf-complement] metamorphic violation:"
                            + " reflected CDF probabilities input=" + mean + ","
                            + sd + "," + distance + " lhs=" + probabilitySum
                            + " rhs=1.0");
        }

        // A second real receiver exercises Cauchy's domain-bound and initial-
        // domain implementations on an interior probability whose quantile is
        // constructed from an ordinary, non-extreme observation.
        int median = data.consumeInt(-4, 4);
        int scale = data.consumeInt(1, 4);
        int quarterSteps = data.consumeInt(1, 8);
        double observation = median + scale * quarterSteps / 4.0;
        CauchyDistribution cauchy = new CauchyDistributionImpl(median, scale);

        final double probability;
        final double quantile;
        try {
            probability = cauchy.cumulativeProbability(observation);
            if (!(probability > 0.0 && probability < 1.0)) {
                return;
            }
            quantile = cauchy.inverseCumulativeProbability(probability);
        } catch (Exception ex) {
            return;
        }

        // The documented inverse-CDF relationship requires inverseCDF(CDF(x))
        // to recover this interior observation. A throw-deleting patch that
        // returns a wrong finite quantile cannot satisfy the relationship.
        if (Double.isNaN(quantile)
                || Math.abs(quantile - observation) > 1.0e-4) {
            throw new RuntimeException(
                    "[oracle:cauchy-input-recovery] metamorphic violation:"
                            + " inverseCDF(CDF(x)) input=" + observation
                            + " lhs=" + quantile + " rhs=" + observation);
        }
    }

    private static boolean inTargetRegion(MathException ex) {
        for (StackTraceElement frame : ex.getStackTrace()) {
            String className = frame.getClassName();
            String methodName = frame.getMethodName();
            if ("inverseCumulativeProbability".equals(methodName)
                    && ("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                            .equals(className)
                        || "org.apache.commons.math.distribution.NormalDistributionImpl"
                            .equals(className))) {
                return true;
            }
            if ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                    .equals(className)
                    && ("bracket".equals(methodName)
                        || "solve".equals(methodName))) {
                return true;
            }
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
- trigger: java.lang.RuntimeException: [oracle:normal-test280-convergence] valid inverse CDF failed

---
## [12] 🧠 LLM call — **harness generation** — model `gpt-6-sol`
<details><summary>▸ Prompt (2 message(s), ~62,556 chars, 1 new)</summary>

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
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException ex) {
            for (StackTraceElement frame : ex.getStackTrace()) {
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                        .equals(frame.getClassName())
                        || "org.apache.commons.math.distribution.NormalDistributionImpl"
                        .equals(frame.getClassName()))
                        && "inverseCumulativeProbability".equals(frame.getMethodName())) {
                    throw new RuntimeException(
                            "[oracle:normal-anchor] valid inverse CDF failed", ex);
                }
                if ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                        .equals(frame.getClassName())
                        && "bracket".equals(frame.getMethodName())) {
                    throw new RuntimeException(
                            "[oracle:normal-anchor] valid inverse CDF failed", ex);
                }
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires this known probability to recover
        // quantile 2; merely suppressing the bracketing throw would not suffice.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-anchor-value] metamorphic violation:"
                            + " known inverse quantile input=0.9772498680518209"
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int step = data.consumeInt(-2, 2);
        int width = data.consumeInt(1, 3);
        double x = mean + sd * step;
        double y = x + sd * width;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        final double p;
        final double quantile;
        final double recovered;
        final double interval;
        final double endpointDifference;
        try {
            p = normal.cumulativeProbability(x);
            if (!(p > 0.001 && p < 0.999)) {
                return;
            }
            quantile = normal.inverseCumulativeProbability(p);
            recovered = normal.cumulativeProbability(quantile);
            interval = normal.cumulativeProbability(x, y);
            endpointDifference =
                    normal.cumulativeProbability(y) - normal.cumulativeProbability(x);
        } catch (MathException ex) {
            for (StackTraceElement frame : ex.getStackTrace()) {
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                        .equals(frame.getClassName())
                        || "org.apache.commons.math.distribution.NormalDistributionImpl"
                        .equals(frame.getClassName()))
                        && "inverseCumulativeProbability".equals(frame.getMethodName())) {
                    throw new RuntimeException(
                            "[oracle:normal-explore] valid inverse CDF failed", ex);
                }
                if ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                        .equals(frame.getClassName())
                        && "bracket".equals(frame.getMethodName())) {
                    throw new RuntimeException(
                            "[oracle:normal-explore] valid inverse CDF failed", ex);
                }
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The documented inverse-CDF relation requires CDF(inverseCDF(p)) = p
        // for these interior probabilities; a throw-deleting patch returning a
        // wrong quantile violates it.
        if (Double.isNaN(recovered) || Math.abs(recovered - p) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-roundtrip] metamorphic violation:"
                            + " CDF(inverseCDF(p)) input=" + p
                            + " lhs=" + recovered + " rhs=" + p);
        }

        // The interval-CDF implementation defines its result as the difference
        // of its endpoint CDFs. Both computations must therefore agree.
        if (Double.isNaN(interval) || Double.isNaN(endpointDifference)
                || Math.abs(interval - endpointDifference) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-interval] metamorphic violation:"
                            + " interval CDF versus endpoint difference input="
                            + x + "," + y + " lhs=" + interval
                            + " rhs=" + endpointDifference);
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException ex) {
            if (inTargetRegion(ex)) {
                throw new RuntimeException(
                        "[oracle:normal-known-quantile] valid inverse CDF failed", ex);
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires this probability to recover its
        // known quantile, 2. Deleting the solver failure without finding the
        // root would not satisfy that contract.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-known-quantile] metamorphic violation:"
                            + " known inverse quantile input=0.9772498680518209"
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-4, 4);
        int sd = data.consumeInt(1, 4);
        int halfSteps = data.consumeInt(-6, 6);
        double x = mean + sd * halfSteps / 2.0;

        NormalDistribution original = new NormalDistributionImpl(mean, sd);
        NormalDistribution scaled = new NormalDistributionImpl(2.0 * mean, 2.0 * sd);

        final double probability;
        final double originalQuantile;
        final double scaledQuantile;
        final double scaledProbability;
        try {
            probability = original.cumulativeProbability(x);
            if (!(probability > 0.001 && probability < 0.999)) {
                return;
            }
            originalQuantile = original.inverseCumulativeProbability(probability);
            scaledQuantile = scaled.inverseCumulativeProbability(probability);
            scaledProbability = scaled.cumulativeProbability(2.0 * x);
        } catch (Exception ex) {
            // Neither side of a relation can be checked unless all calls return.
            return;
        }

        // Scaling both the mean and standard deviation of a normal
        // distribution scales its quantiles by the same positive factor.
        // Comparing two real receivers catches a wrong finite inverse result
        // even if the original bracketing exception has been suppressed.
        if (Double.isNaN(originalQuantile) || Double.isNaN(scaledQuantile)
                || Math.abs(scaledQuantile - 2.0 * originalQuantile) > 1.0e-4) {
            throw new RuntimeException(
                    "[oracle:normal-scale-quantile] metamorphic violation:"
                            + " inverse-CDF scaling input=" + probability
                            + " lhs=" + scaledQuantile
                            + " rhs=" + (2.0 * originalQuantile));
        }

        // The same normal-distribution scaling contract independently
        // requires the CDF at the scaled observation to retain its probability.
        if (Double.isNaN(scaledProbability)
                || Math.abs(scaledProbability - probability) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-scale-cdf] metamorphic violation:"
                            + " CDF scaling input=" + x
                            + " lhs=" + scaledProbability
                            + " rhs=" + probability);
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // Exact receiver and probability from NormalDistributionTest.testMath280.
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException ex) {
            if (inTargetRegion(ex)) {
                throw new RuntimeException(
                        "[oracle:normal-test280] valid inverse CDF failed", ex);
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires this probability to recover 2.
        // Merely deleting the failing throw would not satisfy that contract.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-test280-value] metamorphic violation:"
                            + " known inverse quantile input=0.9772498680518209"
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int halfSteps = data.consumeInt(1, 6);
        double distance = sd * halfSteps / 2.0;
        double left = mean - distance;
        double right = mean + distance;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        final double leftProbability;
        final double rightProbability;
        final double leftQuantile;
        final double rightQuantile;
        final double reportedMass;
        try {
            leftProbability = normal.cumulativeProbability(left);
            rightProbability = normal.cumulativeProbability(right);
            if (!(leftProbability > 0.001 && leftProbability < 0.5
                    && rightProbability > 0.5 && rightProbability < 0.999)) {
                return;
            }
            leftQuantile = normal.inverseCumulativeProbability(leftProbability);
            rightQuantile = normal.inverseCumulativeProbability(rightProbability);
            reportedMass = normal.cumulativeProbability(left, right);
        } catch (Exception ex) {
            // A relation cannot be checked unless every participating call returns.
            return;
        }

        // A normal distribution is symmetric about its mean. Consequently,
        // inverse quantiles at reflected observations sum to twice the mean;
        // a throw-deleting patch that returns incorrect quantiles breaks this.
        double quantileSum = leftQuantile + rightQuantile;
        if (Double.isNaN(quantileSum)
                || Math.abs(quantileSum - 2.0 * mean) > 1.0e-4) {
            throw new RuntimeException(
                    "[oracle:normal-reflected-quantiles] metamorphic violation:"
                            + " reflected inverse quantiles input="
                            + leftProbability + "," + rightProbability
                            + " lhs=" + quantileSum + " rhs=" + (2.0 * mean));
        }

        // Normal symmetry also makes the mass between reflected endpoints
        // equal to one minus twice the lower-tail CDF. This independently
        // cross-checks the reported interval mass against a tail quantity.
        double independentMass = 1.0 - 2.0 * leftProbability;
        if (Double.isNaN(reportedMass)
                || Math.abs(reportedMass - independentMass) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-reflected-band-mass] metamorphic violation:"
                            + " symmetric interval mass input=" + left + "," + right
                            + " lhs=" + reportedMass + " rhs=" + independentMass);
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // Exact receiver and probability from NormalDistributionTest.testMath280.
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (IllegalArgumentException ex) {
            return;
        } catch (MathException ex) {
            boolean inTarget = false;
            for (StackTraceElement frame : ex.getStackTrace()) {
                String name = frame.getClassName();
                String method = frame.getMethodName();
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                        .equals(name)
                        && "inverseCumulativeProbability".equals(method))
                        || ("org.apache.commons.math.distribution.NormalDistributionImpl"
                        .equals(name)
                        && "inverseCumulativeProbability".equals(method))
                        || ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                        .equals(name)
                        && ("bracket".equals(method) || "solve".equals(method)))) {
                    inTarget = true;
                    break;
                }
            }
            if (inTarget) {
                throw new RuntimeException(
                        "[oracle:normal-seed-convergence] valid inverse CDF failed", ex);
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires the known probability to recover
        // quantile 2; merely deleting the bracketing failure would not suffice.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-seed-quantile] metamorphic violation: known inverse quantile"
                            + " input=0.9772498680518209 lhs=" + anchorQuantile
                            + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int halfSteps = data.consumeInt(-6, 6);
        double x = mean + sd * halfSteps / 2.0;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        try {
            double p = normal.cumulativeProbability(x);
            if (p > 0.001 && p < 0.999) {
                double quantile = normal.inverseCumulativeProbability(p);
                // The inverse-CDF contract requires inverseCDF(CDF(x)) to
                // recover an ordinary interior observation x.
                if (Double.isNaN(quantile) || Math.abs(quantile - x) > 1.0e-4) {
                    throw new RuntimeException(
                            "[oracle:normal-input-recovery] metamorphic violation:"
                                    + " inverseCDF(CDF(x)) input=" + x
                                    + " lhs=" + quantile + " rhs=" + x);
                }
            }
        } catch (MathException ex) {
            return;
        } catch (RuntimeException ex) {
            if (ex.getMessage() != null
                    && ex.getMessage().startsWith("[oracle:normal-input-recovery]")) {
                throw ex;
            }
            return;
        }

        int median = data.consumeInt(-4, 4);
        int scale = data.consumeInt(1, 4);
        int quarterSteps = data.consumeInt(-8, 8);
        int width = data.consumeInt(1, 4);
        double left = median + scale * quarterSteps / 4.0;
        double right = left + scale * width / 4.0;
        CauchyDistribution cauchy = new CauchyDistributionImpl(median, scale);
        CauchyDistribution twin = new CauchyDistributionImpl(median, scale);

        final double probability;
        final double quantile;
        final double independentlyReportedProbability;
        final double interval;
        final double endpointDifference;
        try {
            probability = cauchy.cumulativeProbability(left);
            if (!(probability > 0.0 && probability < 1.0)) {
                return;
            }
            quantile = cauchy.inverseCumulativeProbability(probability);
            independentlyReportedProbability = twin.cumulativeProbability(quantile);
            interval = cauchy.cumulativeProbability(left, right);
            endpointDifference =
                    twin.cumulativeProbability(right) - twin.cumulativeProbability(left);
        } catch (Exception ex) {
            // Neither consistency relation applies unless all calls return.
            return;
        }

        // The inverse-CDF contract says CDF(inverseCDF(p)) equals the interior
        // probability p. A separately constructed receiver supplies the CDF.
        if (Double.isNaN(independentlyReportedProbability)
                || Math.abs(independentlyReportedProbability - probability) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:cauchy-twin-probability] metamorphic violation:"
                            + " twin CDF of inverse quantile input=" + probability
                            + " lhs=" + independentlyReportedProbability
                            + " rhs=" + probability);
        }

        // The interval-CDF implementation defines its result as the difference
        // between endpoint CDFs. A twin recomputes those endpoints independently.
        if (Double.isNaN(interval) || Double.isNaN(endpointDifference)
                || Math.abs(interval - endpointDifference) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:cauchy-interval-recomputation] metamorphic violation:"
                            + " interval CDF input=" + left + "," + right
                            + " lhs=" + interval + " rhs=" + endpointDifference);
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorProbability = 0.9772498680518209;
        final double anchorQuantile;

        try {
            anchorQuantile = anchor.inverseCumulativeProbability(anchorProbability);
        } catch (IllegalArgumentException ex) {
            return;
        } catch (MathException ex) {
            for (StackTraceElement frame : ex.getStackTrace()) {
                if (("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                        .equals(frame.getClassName())
                        && "inverseCumulativeProbability".equals(frame.getMethodName()))
                        || ("org.apache.commons.math.distribution.NormalDistributionImpl"
                        .equals(frame.getClassName())
                        && "inverseCumulativeProbability".equals(frame.getMethodName()))
                        || ("org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils"
                        .equals(frame.getClassName())
                        && ("bracket".equals(frame.getMethodName())
                            || "solve".equals(frame.getMethodName())))) {
                    throw new RuntimeException(
                            "[oracle:normal-anchor-partition] valid inverse CDF failed", ex);
                }
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse-CDF contract requires this probability to recover its
        // known quantile, 2. Deleting the bracketing throw without finding the
        // root would not satisfy that contract.
        if (Double.isNaN(anchorQuantile)
                || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-anchor-partition-value] metamorphic violation:"
                            + " known inverse quantile input=" + anchorProbability
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int leftStep = data.consumeInt(-5, 1);
        int firstWidth = data.consumeInt(1, 3);
        int secondWidth = data.consumeInt(1, 3);

        double left = mean + sd * leftStep / 2.0;
        double middle = left + sd * firstWidth / 2.0;
        double right = middle + sd * secondWidth / 2.0;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        final double probability;
        final double quantile;
        final double whole;
        final double first;
        final double second;
        try {
            probability = normal.cumulativeProbability(middle);
            if (!(probability > 0.001 && probability < 0.999)) {
                return;
            }
            quantile = normal.inverseCumulativeProbability(probability);
            whole = normal.cumulativeProbability(left, right);
            first = normal.cumulativeProbability(left, quantile);
            second = normal.cumulativeProbability(quantile, right);
        } catch (Exception ex) {
            return;
        }

        // The interval-CDF implementation defines mass as the difference of
        // endpoint CDFs. Splitting an interval at its inverse-CDF quantile must
        // therefore preserve its total mass. This cross-check can detect a
        // wrong-but-finite quantile even when the anchor no longer throws.
        if (quantile >= left && quantile <= right
                && (Double.isNaN(whole) || Double.isNaN(first)
                    || Double.isNaN(second)
                    || Math.abs(whole - (first + second)) > 2.0e-5)) {
            throw new RuntimeException(
                    "[oracle:normal-quantile-partition] metamorphic violation:"
                            + " interval mass partition input=" + left + ","
                            + middle + "," + right + " lhs=" + whole
                            + " rhs=" + (first + second));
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
Check FAMILIES already covered by accepted harnesses: {cauchy-input-recovery, cauchy-twin-inverse, normal-anchor, normal-anchor-failure, normal-cdf-complement, normal-explore-failure, normal-interval, normal-known-value, normal-reflection-probability, normal-reflection-quantile, normal-roundtrip, normal-seed-recovery, normal-test-convergence, normal-test-quantile, normal-translation, normal-twin-quantile}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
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
<details open><summary>▸ Output (~4,001 chars)</summary>

```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import org.apache.commons.math.MathException;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException ex) {
            for (StackTraceElement frame : ex.getStackTrace()) {
                if ("inverseCumulativeProbability".equals(frame.getMethodName())
                        && ("org.apache.commons.math.distribution.AbstractContinuousDistribution"
                                .equals(frame.getClassName())
                            || "org.apache.commons.math.distribution.NormalDistributionImpl"
                                .equals(frame.getClassName()))) {
                    throw new RuntimeException(
                            "[oracle:normal-quantile-band-anchor] valid inverse CDF failed", ex);
                }
            }
            return;
        } catch (RuntimeException ex) {
            return;
        }

        // The inverse CDF must recover the known quantile 2. Suppressing the
        // bracketing exception without finding the root would break this contract.
        if (Double.isNaN(anchorQuantile) || Math.abs(anchorQuantile - 2.0) > 1.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-quantile-band-anchor-value] metamorphic violation:"
                            + " known inverse quantile input=0.9772498680518209"
                            + " lhs=" + anchorQuantile + " rhs=2.0");
        }

        int mean = data.consumeInt(-5, 5);
        int sd = data.consumeInt(1, 4);
        int leftStep = data.consumeInt(-5, 2);
        int width = data.consumeInt(1, 4);
        double left = mean + sd * leftStep / 2.0;
        double right = left + sd * width / 2.0;
        NormalDistribution normal = new NormalDistributionImpl(mean, sd);

        final double lowProbability;
        final double highProbability;
        final double lowQuantile;
        final double highQuantile;
        final double quantileBandMass;
        try {
            lowProbability = normal.cumulativeProbability(left);
            highProbability = normal.cumulativeProbability(right);
            if (!(lowProbability > 0.001 && highProbability < 0.999
                    && lowProbability < highProbability)) {
                return;
            }
            lowQuantile = normal.inverseCumulativeProbability(lowProbability);
            highQuantile = normal.inverseCumulativeProbability(highProbability);
            if (!(lowQuantile <= highQuantile)) {
                return;
            }
            quantileBandMass =
                    normal.cumulativeProbability(lowQuantile, highQuantile);
        } catch (Exception ex) {
            return;
        }

        // By the inverse-CDF contract, each quantile has its requested CDF.
        // The interval-CDF contract defines band mass as the difference of
        // endpoint CDFs. Thus the mass between these independently computed
        // quantiles must equal the difference of their requested probabilities.
        // A throw-deleting patch that returns wrong quantiles can violate this.
        double requestedMass = highProbability - lowProbability;
        if (Double.isNaN(quantileBandMass)
                || Math.abs(quantileBandMass - requestedMass) > 2.0e-5) {
            throw new RuntimeException(
                    "[oracle:normal-quantile-band-mass] metamorphic violation:"
                            + " mass between inverse-CDF endpoints input="
                            + lowProbability + "," + highProbability
                            + " lhs=" + quantileBandMass + " rhs=" + requestedMass);
        }
    }
}
```

</details>

---
## [13] ⚙️ harness-attempt · `attempt_005`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.RuntimeException: [oracle:normal-quantile-band-anchor] valid inverse CDF failed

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
**output:** **FIRED — [oracle:normal-explore-failure] valid inverse CDF failed**
- reproducing_input_file: /dev/shm/k.yamaguchi/d4j-77586/checkouts/Math_85_buggy/fuzz/attempt_001/crashes/crash-da39a3ee5e6b4b0d3255bfef95601890afd80709

---
## [20] ⚙️ patched-fuzz · `attempt_002`
**output:** **quiet on patched build (no overfit signal)**

---
## [21] ⚙️ patched-fuzz · `attempt_003`
**output:** **quiet on patched build (no overfit signal)**

---
## [22] ⚙️ patched-fuzz · `attempt_004`
**output:** **quiet on patched build (no overfit signal)**

---
## [23] ⚙️ patched-fuzz · `attempt_005`
**output:** **quiet on patched build (no overfit signal)**
