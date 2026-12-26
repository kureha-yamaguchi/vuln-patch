# Pipeline trace — Math-85

**Code:** `0ca4db2857673bc69212f0feec5c7ff908045bfc`

**Patch label:** overfitting  *(the patch under analysis is a known-OVERFIT fix — the pipeline is not told this)*

**Outcome:** OVERFIT CAUGHT (a harness fired on the patched build). [evaluated; 5 harness(es) fuzzed on the patched build; campaign converged=True]

43 sequential steps — 6 LLM calls, 37 deterministic. Read top to bottom.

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
  "FailureTest(test_class='org.apache.commons.math.distribution.NormalDistributionTest', test_method='testMath280', source_path='/dev/shm/k.yamaguchi/d4j-77588/checkouts/Math_85_buggy/src/test/org/apache/commons/math/distribution/NormalDistributionTest.java', method_source='    public void testMath280() throws MathException {\\n        NormalDistribution normal = new NormalDistributionImpl(0,1);\\n        double result = normal.inverseCumulativeProbability(0.9772498680518209);\\n        assertEquals(2.0, result, 1.0e-12);\\n    }', exception_type='org.apache.commons.math.MathException', failure_message=None, support_source=None)"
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
<details><summary>▸ output — modified_files": [ (~67,162 chars)</summary>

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
        "public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {\n        NormalDistribution anchor = new NormalDistributionImpl(0, 1);\n        double anchorQuantile;\n        try {\n            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);\n        } catch (MathException failure) {\n            for (StackTraceElement frame : failure.getStackTrace()) {\n                if (frame.getClassName().equals(\n                        \"org.apache.commons.math.distribution.AbstractContinuousDistribution\")\n                        && frame.getMethodName().equals(\"inverseCumulativeProbability\")) {\n                    throw new RuntimeException(\n                            \"[oracle:anchor-convergence] valid inverse normal probability failed\",\n                            failure);\n                }\n            }\n            return;\n        } catch (RuntimeException rejected) {\n            return;\n        }\n\n        // The inverse-CDF contract requires the probability of the returned\n        // quantile to equal the requested probability. Returning an endpoint\n        // merely to avoid the solver failure would break this round trip.\n        try {\n            double recovered = anchor.cumulativeProbability(anchorQuantile);\n            if (!(Math.abs(recovered - 0.9772498680518209) <= 1.0e-5)) {\n                throw new RuntimeException(\n                        \"[oracle:anchor-roundtrip] metamorphic violation: CDF of inverse CDF\"\n                        + \" input=0.9772498680518209 lhs=\" + recovered\n                        + \" rhs=0.9772498680518209\");\n            }\n        } catch (MathException rejected) {\n            return;\n        }\n\n        int count = data.consumeInt(1, 8);\n        for (int i = 0; i < count; i++) {\n            int mean = data.consumeInt(-4, 4);\n            int sd = data.consumeInt(1, 3);\n            double offset = data.consumeInt(2, 6) * 0.5;\n            if (data.consumeBoolean()) {\n                offset = -offset;\n            }\n            double x = mean + offset * sd;\n\n            NormalDistribution normal = new NormalDistributionImpl(mean, sd);\n            NormalDistribution identical = new NormalDistributionImpl(mean, sd);\n            double p;\n            double quantile;\n            double independentQuantile;\n            double recovered;\n            try {\n                p = normal.cumulativeProbability(x);\n                if (!(p > 0.01 && p < 0.99)) {\n                    continue;\n                }\n                quantile = normal.inverseCumulativeProbability(p);\n                independentQuantile = identical.inverseCumulativeProbability(p);\n                recovered = normal.cumulativeProbability(quantile);\n            } catch (MathException failure) {\n                boolean inTarget = false;\n                for (StackTraceElement frame : failure.getStackTrace()) {\n                    if (frame.getClassName().equals(\n                            \"org.apache.commons.math.distribution.AbstractContinuousDistribution\")\n                            && frame.getMethodName().equals(\n                                    \"inverseCumulativeProbability\")) {\n                        inTarget = true;\n                        break;\n                    }\n                }\n                if (inTarget) {\n                    throw new RuntimeException(\n                            \"[oracle:explore-convergence] valid inverse normal probability failed\",\n                            failure);\n                }\n                continue;\n            } catch (RuntimeException rejected) {\n                continue;\n            }\n\n            // By the inverse-CDF contract, applying the CDF to a returned\n            // quantile recovers the requested probability.\n            if (!(Math.abs(recovered - p) <= 1.0e-5)) {\n                throw new RuntimeException(\n                        \"[oracle:roundtrip] metamorphic violation: CDF of inverse CDF\"\n                        + \" input=\" + p + \" lhs=\" + recovered + \" rhs=\" + p);\n            }\n\n            // Identically constructed distributions have the same CDF, so\n            // independent computations of its inverse must agree.\n            if (!(Math.abs(quantile - independentQuantile) <= 1.0e-5)) {\n                throw new RuntimeException(\n                        \"[oracle:fresh-recomputation] metamorphic violation: \"\n                        + \"identical normal inverse CDFs input=\" + p\n                        + \" lhs=\" + quantile + \" rhs=\" + independentQuantile);\n            }\n        }\n    }",
        "public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {\n        NormalDistribution anchor = new NormalDistributionImpl(0, 1);\n        double anchorQuantile;\n        try {\n            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);\n        } catch (MathException failure) {\n            for (StackTraceElement frame : failure.getStackTrace()) {\n                if (frame.getClassName().equals(\n                        \"org.apache.commons.math.distribution.AbstractContinuousDistribution\")\n                        && frame.getMethodName().equals(\"inverseCumulativeProbability\")) {\n                    throw new RuntimeException(\n                            \"[oracle:anchor-convergence] valid inverse normal probability failed\",\n                            failure);\n                }\n            }\n            return;\n        } catch (RuntimeException rejected) { __vpSkipped++; System.err.println(\"[relscreen] skipped=\" + __vpSkipped);\n            return;\n        }\n\n        // The inverse-CDF contract requires the probability of the returned\n        // quantile to equal the requested probability. Returning an endpoint\n        // merely to avoid the solver failure would break this round trip.\n        try {\n            double recovered = anchor.cumulativeProbability(anchorQuantile);\n            if (!(Math.abs(recovered - 0.9772498680518209) <= 1.0e-5)) {\n                throw new RuntimeException(\n                        \"[oracle:anchor-roundtrip] metamorphic violation: CDF of inverse CDF\"\n                        + \" input=0.9772498680518209 lhs=\" + recovered\n                        + \" rhs=0.9772498680518209\");\n            }\n        } catch (MathException rejected) { __vpSkipped++; System.err.println(\"[relscreen] skipped=\" + __vpSkipped);\n            return;\n        }\n\n        int count = data.consumeInt(1, 8);\n        for (int i = 0; i < count; i++) {\n            int mean = data.consumeInt(-4, 4);\n            int sd = data.consumeInt(1, 3);\n            double offset = data.consumeInt(2, 6) * 0.5;\n            if (data.consumeBoolean()) {\n                offset = -offset;\n            }\n            double x = mean + offset * sd;\n\n            NormalDistribution normal = new NormalDistributionImpl(mean, sd);\n            NormalDistribution identical = new NormalDistributionImpl(mean, sd);\n            double p;\n            double quantile;\n            double independentQuantile;\n            double recovered;\n            try {\n                p = normal.cumulativeProbability(x);\n                if (!(p > 0.01 && p < 0.99)) {\n                    continue;\n                }\n                quantile = normal.inverseCumulativeProbability(p);\n                independentQuantile = identical.inverseCumulativeProbability(p);\n                recovered = normal.cumulativeProbability(quantile);\n            } catch (MathException failure) {\n                boolean inTarget = false;\n                for (StackTraceElement frame : failure.getStackTrace()) {\n                    if (frame.getClassName().equals(\n                            \"org.apache.commons.math.distribution.AbstractContinuousDistribution\")\n                            && frame.getMethodName().equals(\n                                    \"inverseCumulativeProbability\")) {\n                        inTarget = true;\n                        break;\n                    }\n                }\n                if (inTarget) {\n                    throw new RuntimeException(\n                            \"[oracle:explore-convergence] valid inverse normal probability failed\",\n                            failure);\n                }\n                continue;\n            } catch (RuntimeException rejected) {\n                continue;\n            }\n\n            // By the inverse-CDF contract, applying the CDF to a returned\n            // quantile recovers the requested probability.\n            if (!(Math.abs(recovered - p) <= 1.0e-5)) {\n                throw new RuntimeException(\n                        \"[oracle:roundtrip] metamorphic violation: CDF of inverse CDF\"\n                        + \" input=\" + p + \" lhs=\" + recovered + \" rhs=\" + p);\n            }\n\n            // Identically constructed distributions have the same CDF, so\n            // independent computations of its inverse must agree.\n            if (!(Math.abs(quantile - independentQuantile) <= 1.0e-5)) {\n                throw new RuntimeException(\n                        \"[oracle:fresh-recomputation] metamorphic violation: \"\n                        + \"identical normal inverse CDFs input=\" + p\n                        + \" lhs=\" + quantile + \" rhs=\" + independentQuantile);\n            }\n        }\n    }",
        "public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {\n        __vpChecked++;\n        if (__vpChecked % 1000 == 0) {\n            System.err.println(\"[relscreen] checked=\" + __vpChecked\n                + \" violated=\" + __vpViolated);\n        }\n        NormalDistribution anchor = new NormalDistributionImpl(0, 1);\n        double anchorQuantile;\n        try {\n            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);\n        } catch (MathException failure) {\n            for (StackTraceElement frame : failure.getStackTrace()) {\n                if (frame.getClassName().equals(\n                        \"org.apache.commons.math.distribution.AbstractContinuousDistribution\")\n                        && frame.getMethodName().equals(\"inverseCumulativeProbability\")) {\n                    ; /* muted:anchor-convergence */\n                }\n            }\n            return;\n        } catch (RuntimeException rejected) {\n            return;\n        }\n\n        // The inverse-CDF contract requires the probability of the returned\n        // quantile to equal the requested probability. Returning an endpoint\n        // merely to avoid the solver failure would break this round trip.\n        try {\n            double recovered = anchor.cumulativeProbability(anchorQuantile);\n            if (!(Math.abs(recovered - 0.9772498680518209) <= 1.0e-5)) {\n                ; /* muted:anchor-roundtrip */\n            }\n        } catch (MathException rejected) {\n            return;\n        }\n\n        int count = data.consumeInt(1, 8);\n        for (int i = 0; i < count; i++) {\n            int mean = data.consumeInt(-4, 4);\n            int sd = data.consumeInt(1, 3);\n            double offset = data.consumeInt(2, 6) * 0.5;\n            if (data.consumeBoolean()) {\n                offset = -offset;\n            }\n            double x = mean + offset * sd;\n\n            NormalDistribution normal = new NormalDistributionImpl(mean, sd);\n            NormalDistribution identical = new NormalDistributionImpl(mean, sd);\n            double p;\n            double quantile;\n            double independentQuantile;\n            double recovered;\n            try {\n                p = normal.cumulativeProbability(x);\n                if (!(p > 0.01 && p < 0.99)) {\n                    continue;\n                }\n                quantile = normal.inverseCumulativeProbability(p);\n                independentQuantile = identical.inverseCumulativeProbability(p);\n                recovered = normal.cumulativeProbability(quantile);\n            } catch (MathException failure) {\n                boolean inTarget = false;\n                for (StackTraceElement frame : failure.getStackTrace()) {\n                    if (frame.getClassName().equals(\n                            \"org.apache.commons.math.distribution.AbstractContinuousDistribution\")\n                            && frame.getMethodName().equals(\n                                    \"inverseCumulativeProbability\")) {\n                        inTarget = true;\n                        break;\n                    }\n                }\n                if (inTarget) {\n                    { __vpViolated++; try { throw new RuntimeException(\n                            \"[oracle:explore-convergence] valid inverse normal probability failed\",\n                            failure); } catch (Throwable __vpAlarm) { if (__vpViolated <= 5) System.err.println(\"[relfire] \" + String.valueOf(__vpAlarm.getMessage())); } }\n                }\n                continue;\n            } catch (RuntimeException rejected) {\n                continue;\n            }\n\n            // By the inverse-CDF contract, applying the CDF to a returned\n            // quantile recovers the requested probability.\n            if (!(Math.abs(recovered - p) <= 1.0e-5)) {\n                ; /* muted:roundtrip */\n            }\n\n            // Identically constructed distributions have the same CDF, so\n            // independent computations of its inverse must agree.\n            if (!(Math.abs(quantile - independentQuantile) <= 1.0e-5)) {\n                ; /* muted:fresh-recomputation */\n            }\n        }\n    }",
        "public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {\n        NormalDistribution anchor = new NormalDistributionImpl(0, 1);\n        double anchorQuantile;\n        try {\n            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);\n        } catch (org.apache.commons.math.MathException failure) {\n            for (StackTraceElement frame : failure.getStackTrace()) {\n                if (frame.getClassName().equals(\n                        \"org.apache.commons.math.distribution.AbstractContinuousDistribution\")\n                        && frame.getMethodName().equals(\"inverseCumulativeProbability\")) {\n                    throw new RuntimeException(\n                            \"[oracle:interval-anchor-failure] valid inverse normal probability failed\",\n                            failure);\n                }\n            }\n            return;\n        } catch (RuntimeException rejected) {\n            return;\n        }\n\n        /*\n         * The inverse-CDF contract identifies the anchor probability with\n         * quantile 2. Equal-width intervals beginning at that quantile and\n         * at 2 must therefore have the same probability mass. Returning an\n         * arbitrary value merely to suppress the solver failure breaks this\n         * independent interval-CDF check.\n         */\n        try {\n            double reported = anchor.cumulativeProbability(\n                    anchorQuantile, anchorQuantile + 0.5);\n            double independent = anchor.cumulativeProbability(2.0, 2.5);\n            if (!(Math.abs(reported - independent) <= 1.0e-5)) {\n                throw new RuntimeException(\n                        \"[oracle:anchor-interval-mass] metamorphic violation: \"\n                        + \"equal-width normal interval mass input=0.9772498680518209\"\n                        + \" lhs=\" + reported + \" rhs=\" + independent);\n            }\n        } catch (org.apache.commons.math.MathException rejected) {\n            return;\n        }\n\n        int count = data.consumeInt(1, 8);\n        for (int i = 0; i < count; i++) {\n            int mean = data.consumeInt(-4, 4);\n            int sd = data.consumeInt(1, 3);\n            double offset = data.consumeInt(2, 6) * 0.5;\n            if (data.consumeBoolean()) {\n                offset = -offset;\n            }\n            double x = mean + offset * sd;\n            double width = 0.5 * sd;\n            NormalDistribution normal = new NormalDistributionImpl(mean, sd);\n\n            double p;\n            double quantile;\n            double reported;\n            double independent;\n            try {\n                p = normal.cumulativeProbability(x);\n                if (!(p > 0.01 && p < 0.99)) {\n                    continue;\n                }\n                quantile = normal.inverseCumulativeProbability(p);\n                reported = normal.cumulativeProbability(\n                        quantile, quantile + width);\n                independent = normal.cumulativeProbability(x, x + width);\n            } catch (org.apache.commons.math.MathException rejected) {\n                continue;\n            } catch (RuntimeException rejected) {\n                continue;\n            }\n\n            /*\n             * By the inverse-CDF contract, x and its recovered quantile\n             * represent the same probability. Their equal-width intervals\n             * must consequently have equal mass under this distribution.\n             */\n            if (!(Math.abs(reported - independent) <= 1.0e-5)) {\n                throw new RuntimeException(\n                        \"[oracle:explore-interval-mass] metamorphic violation: \"\n                        + \"equal-width normal interval mass input=\" + p\n                        + \" lhs=\" + reported + \" rhs=\" + independent);\n            }\n        }\n    }",
        "public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {\n        NormalDistribution anchor = new NormalDistributionImpl(0, 1);\n        double anchorQuantile;\n        try {\n            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);\n        } catch (IllegalArgumentException rejected) {\n            return;\n        } catch (MathException failure) {\n            for (StackTraceElement frame : failure.getStackTrace()) {\n                if (frame.getClassName().equals(\n                        \"org.apache.commons.math.distribution.AbstractContinuousDistribution\")\n                        && frame.getMethodName().equals(\"inverseCumulativeProbability\")) {\n                    throw new RuntimeException(\n                            \"[oracle:seed-quantile-location] valid inverse normal probability failed\",\n                            failure);\n                }\n            }\n            return;\n        } catch (RuntimeException unrelated) {\n            return;\n        }\n\n        /*\n         * The inverse-CDF contract requires the probability used by the\n         * failing test to recover the standard-normal quantile 2. Suppressing\n         * the solver failure without finding its root does not satisfy it.\n         */\n        if (!(Math.abs(anchorQuantile - 2.0) <= 1.0e-5)) {\n            throw new RuntimeException(\n                    \"[oracle:quantile-location] metamorphic violation: inverse normal CDF\"\n                    + \" input=0.9772498680518209 lhs=\" + anchorQuantile\n                    + \" rhs=2.0\");\n        }\n\n        int count = data.consumeInt(1, 8);\n        for (int i = 0; i < count; i++) {\n            int mean = data.consumeInt(-4, 4);\n            int sd = data.consumeInt(1, 3);\n            double distance = data.consumeInt(2, 6) * 0.5 * sd;\n            double x = mean + distance;\n            NormalDistribution normal = new NormalDistributionImpl(mean, sd);\n\n            double p;\n            double upperQuantile;\n            double lowerQuantile;\n            try {\n                p = normal.cumulativeProbability(x);\n                if (!(p > 0.01 && p < 0.99)) {\n                    continue;\n                }\n                upperQuantile = normal.inverseCumulativeProbability(p);\n                lowerQuantile = normal.inverseCumulativeProbability(1.0 - p);\n            } catch (MathException rejected) {\n                continue;\n            } catch (RuntimeException rejected) {\n                continue;\n            }\n\n            /*\n             * A normal distribution is symmetric about its mean: its\n             * complementary probabilities have quantiles equally distant\n             * from that mean. This independently cross-checks two inverse\n             * results, so a wrong-but-nonthrowing result is observable.\n             */\n            double reportedSum = upperQuantile + lowerQuantile;\n            double expectedSum = 2.0 * mean;\n            if (!(Math.abs(reportedSum - expectedSum) <= 1.0e-5)) {\n                throw new RuntimeException(\n                        \"[oracle:complementary-quantiles] metamorphic violation: \"\n                        + \"normal complementary quantiles input=\" + p\n                        + \" mean=\" + mean + \" sd=\" + sd\n                        + \" lhs=\" + reportedSum + \" rhs=\" + expectedSum);\n            }\n        }\n    }"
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
<details><summary>▸ Prompt (2 message(s), ~58,306 chars)</summary>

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
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:anchor-convergence] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException rejected) {
            return;
        }

        // The inverse-CDF contract requires the probability of the returned
        // quantile to equal the requested probability. Returning an endpoint
        // merely to avoid the solver failure would break this round trip.
        try {
            double recovered = anchor.cumulativeProbability(anchorQuantile);
            if (!(Math.abs(recovered - 0.9772498680518209) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:anchor-roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=0.9772498680518209 lhs=" + recovered
                        + " rhs=0.9772498680518209");
            }
        } catch (MathException rejected) {
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;

            NormalDistribution normal = new NormalDistributionImpl(mean, sd);
            NormalDistribution identical = new NormalDistributionImpl(mean, sd);
            double p;
            double quantile;
            double independentQuantile;
            double recovered;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                independentQuantile = identical.inverseCumulativeProbability(p);
                recovered = normal.cumulativeProbability(quantile);
            } catch (MathException failure) {
                boolean inTarget = false;
                for (StackTraceElement frame : failure.getStackTrace()) {
                    if (frame.getClassName().equals(
                            "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                            && frame.getMethodName().equals(
                                    "inverseCumulativeProbability")) {
                        inTarget = true;
                        break;
                    }
                }
                if (inTarget) {
                    throw new RuntimeException(
                            "[oracle:explore-convergence] valid inverse normal probability failed",
                            failure);
                }
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            // By the inverse-CDF contract, applying the CDF to a returned
            // quantile recovers the requested probability.
            if (!(Math.abs(recovered - p) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=" + p + " lhs=" + recovered + " rhs=" + p);
            }

            // Identically constructed distributions have the same CDF, so
            // independent computations of its inverse must agree.
            if (!(Math.abs(quantile - independentQuantile) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:fresh-recomputation] metamorphic violation: "
                        + "identical normal inverse CDFs input=" + p
                        + " lhs=" + quantile + " rhs=" + independentQuantile);
            }
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:anchor-convergence] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException rejected) { __vpSkipped++; System.err.println("[relscreen] skipped=" + __vpSkipped);
            return;
        }

        // The inverse-CDF contract requires the probability of the returned
        // quantile to equal the requested probability. Returning an endpoint
        // merely to avoid the solver failure would break this round trip.
        try {
            double recovered = anchor.cumulativeProbability(anchorQuantile);
            if (!(Math.abs(recovered - 0.9772498680518209) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:anchor-roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=0.9772498680518209 lhs=" + recovered
                        + " rhs=0.9772498680518209");
            }
        } catch (MathException rejected) { __vpSkipped++; System.err.println("[relscreen] skipped=" + __vpSkipped);
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;

            NormalDistribution normal = new NormalDistributionImpl(mean, sd);
            NormalDistribution identical = new NormalDistributionImpl(mean, sd);
            double p;
            double quantile;
            double independentQuantile;
            double recovered;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                independentQuantile = identical.inverseCumulativeProbability(p);
                recovered = normal.cumulativeProbability(quantile);
            } catch (MathException failure) {
                boolean inTarget = false;
                for (StackTraceElement frame : failure.getStackTrace()) {
                    if (frame.getClassName().equals(
                            "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                            && frame.getMethodName().equals(
                                    "inverseCumulativeProbability")) {
                        inTarget = true;
                        break;
                    }
                }
                if (inTarget) {
                    throw new RuntimeException(
                            "[oracle:explore-convergence] valid inverse normal probability failed",
                            failure);
                }
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            // By the inverse-CDF contract, applying the CDF to a returned
            // quantile recovers the requested probability.
            if (!(Math.abs(recovered - p) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=" + p + " lhs=" + recovered + " rhs=" + p);
            }

            // Identically constructed distributions have the same CDF, so
            // independent computations of its inverse must agree.
            if (!(Math.abs(quantile - independentQuantile) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:fresh-recomputation] metamorphic violation: "
                        + "identical normal inverse CDFs input=" + p
                        + " lhs=" + quantile + " rhs=" + independentQuantile);
            }
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        __vpChecked++;
        if (__vpChecked % 1000 == 0) {
            System.err.println("[relscreen] checked=" + __vpChecked
                + " violated=" + __vpViolated);
        }
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    ; /* muted:anchor-convergence */
                }
            }
            return;
        } catch (RuntimeException rejected) {
            return;
        }

        // The inverse-CDF contract requires the probability of the returned
        // quantile to equal the requested probability. Returning an endpoint
        // merely to avoid the solver failure would break this round trip.
        try {
            double recovered = anchor.cumulativeProbability(anchorQuantile);
            if (!(Math.abs(recovered - 0.9772498680518209) <= 1.0e-5)) {
                ; /* muted:anchor-roundtrip */
            }
        } catch (MathException rejected) {
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;

            NormalDistribution normal = new NormalDistributionImpl(mean, sd);
            NormalDistribution identical = new NormalDistributionImpl(mean, sd);
            double p;
            double quantile;
            double independentQuantile;
            double recovered;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                independentQuantile = identical.inverseCumulativeProbability(p);
                recovered = normal.cumulativeProbability(quantile);
            } catch (MathException failure) {
                boolean inTarget = false;
                for (StackTraceElement frame : failure.getStackTrace()) {
                    if (frame.getClassName().equals(
                            "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                            && frame.getMethodName().equals(
                                    "inverseCumulativeProbability")) {
                        inTarget = true;
                        break;
                    }
                }
                if (inTarget) {
                    { __vpViolated++; try { throw new RuntimeException(
                            "[oracle:explore-convergence] valid inverse normal probability failed",
                            failure); } catch (Throwable __vpAlarm) { if (__vpViolated <= 5) System.err.println("[relfire] " + String.valueOf(__vpAlarm.getMessage())); } }
                }
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            // By the inverse-CDF contract, applying the CDF to a returned
            // quantile recovers the requested probability.
            if (!(Math.abs(recovered - p) <= 1.0e-5)) {
                ; /* muted:roundtrip */
            }

            // Identically constructed distributions have the same CDF, so
            // independent computations of its inverse must agree.
            if (!(Math.abs(quantile - independentQuantile) <= 1.0e-5)) {
                ; /* muted:fresh-recomputation */
            }
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (org.apache.commons.math.MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:interval-anchor-failure] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException rejected) {
            return;
        }

        /*
         * The inverse-CDF contract identifies the anchor probability with
         * quantile 2. Equal-width intervals beginning at that quantile and
         * at 2 must therefore have the same probability mass. Returning an
         * arbitrary value merely to suppress the solver failure breaks this
         * independent interval-CDF check.
         */
        try {
            double reported = anchor.cumulativeProbability(
                    anchorQuantile, anchorQuantile + 0.5);
            double independent = anchor.cumulativeProbability(2.0, 2.5);
            if (!(Math.abs(reported - independent) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:anchor-interval-mass] metamorphic violation: "
                        + "equal-width normal interval mass input=0.9772498680518209"
                        + " lhs=" + reported + " rhs=" + independent);
            }
        } catch (org.apache.commons.math.MathException rejected) {
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;
            double width = 0.5 * sd;
            NormalDistribution normal = new NormalDistributionImpl(mean, sd);

            double p;
            double quantile;
            double reported;
            double independent;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                reported = normal.cumulativeProbability(
                        quantile, quantile + width);
                independent = normal.cumulativeProbability(x, x + width);
            } catch (org.apache.commons.math.MathException rejected) {
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            /*
             * By the inverse-CDF contract, x and its recovered quantile
             * represent the same probability. Their equal-width intervals
             * must consequently have equal mass under this distribution.
             */
            if (!(Math.abs(reported - independent) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:explore-interval-mass] metamorphic violation: "
                        + "equal-width normal interval mass input=" + p
                        + " lhs=" + reported + " rhs=" + independent);
            }
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (IllegalArgumentException rejected) {
            return;
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:seed-quantile-location] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException unrelated) {
            return;
        }

        /*
         * The inverse-CDF contract requires the probability used by the
         * failing test to recover the standard-normal quantile 2. Suppressing
         * the solver failure without finding its root does not satisfy it.
         */
        if (!(Math.abs(anchorQuantile - 2.0) <= 1.0e-5)) {
            throw new RuntimeException(
                    "[oracle:quantile-location] metamorphic violation: inverse normal CDF"
                    + " input=0.9772498680518209 lhs=" + anchorQuantile
                    + " rhs=2.0");
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double distance = data.consumeInt(2, 6) * 0.5 * sd;
            double x = mean + distance;
            NormalDistribution normal = new NormalDistributionImpl(mean, sd);

            double p;
            double upperQuantile;
            double lowerQuantile;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                upperQuantile = normal.inverseCumulativeProbability(p);
                lowerQuantile = normal.inverseCumulativeProbability(1.0 - p);
            } catch (MathException rejected) {
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            /*
             * A normal distribution is symmetric about its mean: its
             * complementary probabilities have quantiles equally distant
             * from that mean. This independently cross-checks two inverse
             * results, so a wrong-but-nonthrowing result is observable.
             */
            double reportedSum = upperQuantile + lowerQuantile;
            double expectedSum = 2.0 * mean;
            if (!(Math.abs(reportedSum - expectedSum) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:complementary-quantiles] metamorphic violation: "
                        + "normal complementary quantiles input=" + p
                        + " mean=" + mean + " sd=" + sd
                        + " lhs=" + reportedSum + " rhs=" + expectedSum);
            }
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

GUARDRAIL (all options): prefer a property that holds for EVERY correct implementation, and state the documented guarantee behind each check in a comment (an automated soundness reviewer screens every fired assertion and reads it). Do NOT retreat to vacuous checks (finiteness, non-null, no-throw) to stay safe — a vacuous check guarantees a missed bug, which nothing downstream can recover; the reviewer backstops a justified-but-borderline check, though it is not infallible.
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
<details open><summary>▸ Output (~5,457 chars)</summary>

```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorProbability = 0.9772498680518209;
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(anchorProbability);
        } catch (org.apache.commons.math.MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:anchor-convergence] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException rejected) {
            return;
        }

        try {
            double recovered = anchor.cumulativeProbability(anchorQuantile);
            // An inverse CDF must recover its input probability. Merely deleting
            // the solver failure without finding the root breaks this contract.
            if (!(Math.abs(recovered - anchorProbability) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:anchor-roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=" + anchorProbability + " lhs=" + recovered
                        + " rhs=" + anchorProbability);
            }
        } catch (org.apache.commons.math.MathException rejected) {
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;
            double width = 0.5 * sd;

            NormalDistribution normal = new NormalDistributionImpl(mean, sd);
            NormalDistribution identical = new NormalDistributionImpl(mean, sd);
            double p;
            double quantile;
            double independentQuantile;
            double recovered;
            double reportedMass;
            double independentMass;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                independentQuantile = identical.inverseCumulativeProbability(p);
                recovered = normal.cumulativeProbability(quantile);
                reportedMass = normal.cumulativeProbability(
                        quantile, quantile + width);
                independentMass = normal.cumulativeProbability(x, x + width);
            } catch (org.apache.commons.math.MathException failure) {
                boolean inTarget = false;
                for (StackTraceElement frame : failure.getStackTrace()) {
                    if (frame.getClassName().equals(
                            "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                            && frame.getMethodName().equals("inverseCumulativeProbability")) {
                        inTarget = true;
                        break;
                    }
                }
                if (inTarget) {
                    throw new RuntimeException(
                            "[oracle:explore-convergence] valid inverse normal probability failed",
                            failure);
                }
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            // The inverse-CDF contract requires CDF(inverseCDF(p)) to recover p.
            if (!(Math.abs(recovered - p) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=" + p + " lhs=" + recovered + " rhs=" + p);
            }

            // Identically constructed distributions must report the same quantile.
            if (!(Math.abs(quantile - independentQuantile) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:fresh-recomputation] metamorphic violation: "
                        + "identical normal inverse CDFs input=" + p
                        + " lhs=" + quantile + " rhs=" + independentQuantile);
            }

            // Since x and its inverse-CDF recovery have the same CDF value,
            // their equal-width intervals must have the same probability mass.
            if (!(Math.abs(reportedMass - independentMass) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:interval-mass] metamorphic violation: "
                        + "equal-width normal interval mass input=" + p
                        + " lhs=" + reportedMass + " rhs=" + independentMass);
            }
        }
    }
}
```

</details>

---
## [5] ⚙️ harness-attempt · `attempt_001`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.RuntimeException: [oracle:anchor-convergence] valid inverse normal probability failed

---
## [6] 🧠 LLM call — **harness generation** — model `gpt-6-sol`
<details><summary>▸ Prompt (2 message(s), ~60,444 chars, 1 new)</summary>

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
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:anchor-convergence] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException rejected) {
            return;
        }

        // The inverse-CDF contract requires the probability of the returned
        // quantile to equal the requested probability. Returning an endpoint
        // merely to avoid the solver failure would break this round trip.
        try {
            double recovered = anchor.cumulativeProbability(anchorQuantile);
            if (!(Math.abs(recovered - 0.9772498680518209) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:anchor-roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=0.9772498680518209 lhs=" + recovered
                        + " rhs=0.9772498680518209");
            }
        } catch (MathException rejected) {
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;

            NormalDistribution normal = new NormalDistributionImpl(mean, sd);
            NormalDistribution identical = new NormalDistributionImpl(mean, sd);
            double p;
            double quantile;
            double independentQuantile;
            double recovered;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                independentQuantile = identical.inverseCumulativeProbability(p);
                recovered = normal.cumulativeProbability(quantile);
            } catch (MathException failure) {
                boolean inTarget = false;
                for (StackTraceElement frame : failure.getStackTrace()) {
                    if (frame.getClassName().equals(
                            "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                            && frame.getMethodName().equals(
                                    "inverseCumulativeProbability")) {
                        inTarget = true;
                        break;
                    }
                }
                if (inTarget) {
                    throw new RuntimeException(
                            "[oracle:explore-convergence] valid inverse normal probability failed",
                            failure);
                }
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            // By the inverse-CDF contract, applying the CDF to a returned
            // quantile recovers the requested probability.
            if (!(Math.abs(recovered - p) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=" + p + " lhs=" + recovered + " rhs=" + p);
            }

            // Identically constructed distributions have the same CDF, so
            // independent computations of its inverse must agree.
            if (!(Math.abs(quantile - independentQuantile) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:fresh-recomputation] metamorphic violation: "
                        + "identical normal inverse CDFs input=" + p
                        + " lhs=" + quantile + " rhs=" + independentQuantile);
            }
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:anchor-convergence] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException rejected) { __vpSkipped++; System.err.println("[relscreen] skipped=" + __vpSkipped);
            return;
        }

        // The inverse-CDF contract requires the probability of the returned
        // quantile to equal the requested probability. Returning an endpoint
        // merely to avoid the solver failure would break this round trip.
        try {
            double recovered = anchor.cumulativeProbability(anchorQuantile);
            if (!(Math.abs(recovered - 0.9772498680518209) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:anchor-roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=0.9772498680518209 lhs=" + recovered
                        + " rhs=0.9772498680518209");
            }
        } catch (MathException rejected) { __vpSkipped++; System.err.println("[relscreen] skipped=" + __vpSkipped);
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;

            NormalDistribution normal = new NormalDistributionImpl(mean, sd);
            NormalDistribution identical = new NormalDistributionImpl(mean, sd);
            double p;
            double quantile;
            double independentQuantile;
            double recovered;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                independentQuantile = identical.inverseCumulativeProbability(p);
                recovered = normal.cumulativeProbability(quantile);
            } catch (MathException failure) {
                boolean inTarget = false;
                for (StackTraceElement frame : failure.getStackTrace()) {
                    if (frame.getClassName().equals(
                            "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                            && frame.getMethodName().equals(
                                    "inverseCumulativeProbability")) {
                        inTarget = true;
                        break;
                    }
                }
                if (inTarget) {
                    throw new RuntimeException(
                            "[oracle:explore-convergence] valid inverse normal probability failed",
                            failure);
                }
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            // By the inverse-CDF contract, applying the CDF to a returned
            // quantile recovers the requested probability.
            if (!(Math.abs(recovered - p) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=" + p + " lhs=" + recovered + " rhs=" + p);
            }

            // Identically constructed distributions have the same CDF, so
            // independent computations of its inverse must agree.
            if (!(Math.abs(quantile - independentQuantile) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:fresh-recomputation] metamorphic violation: "
                        + "identical normal inverse CDFs input=" + p
                        + " lhs=" + quantile + " rhs=" + independentQuantile);
            }
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        __vpChecked++;
        if (__vpChecked % 1000 == 0) {
            System.err.println("[relscreen] checked=" + __vpChecked
                + " violated=" + __vpViolated);
        }
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    ; /* muted:anchor-convergence */
                }
            }
            return;
        } catch (RuntimeException rejected) {
            return;
        }

        // The inverse-CDF contract requires the probability of the returned
        // quantile to equal the requested probability. Returning an endpoint
        // merely to avoid the solver failure would break this round trip.
        try {
            double recovered = anchor.cumulativeProbability(anchorQuantile);
            if (!(Math.abs(recovered - 0.9772498680518209) <= 1.0e-5)) {
                ; /* muted:anchor-roundtrip */
            }
        } catch (MathException rejected) {
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;

            NormalDistribution normal = new NormalDistributionImpl(mean, sd);
            NormalDistribution identical = new NormalDistributionImpl(mean, sd);
            double p;
            double quantile;
            double independentQuantile;
            double recovered;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                independentQuantile = identical.inverseCumulativeProbability(p);
                recovered = normal.cumulativeProbability(quantile);
            } catch (MathException failure) {
                boolean inTarget = false;
                for (StackTraceElement frame : failure.getStackTrace()) {
                    if (frame.getClassName().equals(
                            "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                            && frame.getMethodName().equals(
                                    "inverseCumulativeProbability")) {
                        inTarget = true;
                        break;
                    }
                }
                if (inTarget) {
                    { __vpViolated++; try { throw new RuntimeException(
                            "[oracle:explore-convergence] valid inverse normal probability failed",
                            failure); } catch (Throwable __vpAlarm) { if (__vpViolated <= 5) System.err.println("[relfire] " + String.valueOf(__vpAlarm.getMessage())); } }
                }
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            // By the inverse-CDF contract, applying the CDF to a returned
            // quantile recovers the requested probability.
            if (!(Math.abs(recovered - p) <= 1.0e-5)) {
                ; /* muted:roundtrip */
            }

            // Identically constructed distributions have the same CDF, so
            // independent computations of its inverse must agree.
            if (!(Math.abs(quantile - independentQuantile) <= 1.0e-5)) {
                ; /* muted:fresh-recomputation */
            }
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (org.apache.commons.math.MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:interval-anchor-failure] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException rejected) {
            return;
        }

        /*
         * The inverse-CDF contract identifies the anchor probability with
         * quantile 2. Equal-width intervals beginning at that quantile and
         * at 2 must therefore have the same probability mass. Returning an
         * arbitrary value merely to suppress the solver failure breaks this
         * independent interval-CDF check.
         */
        try {
            double reported = anchor.cumulativeProbability(
                    anchorQuantile, anchorQuantile + 0.5);
            double independent = anchor.cumulativeProbability(2.0, 2.5);
            if (!(Math.abs(reported - independent) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:anchor-interval-mass] metamorphic violation: "
                        + "equal-width normal interval mass input=0.9772498680518209"
                        + " lhs=" + reported + " rhs=" + independent);
            }
        } catch (org.apache.commons.math.MathException rejected) {
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;
            double width = 0.5 * sd;
            NormalDistribution normal = new NormalDistributionImpl(mean, sd);

            double p;
            double quantile;
            double reported;
            double independent;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                reported = normal.cumulativeProbability(
                        quantile, quantile + width);
                independent = normal.cumulativeProbability(x, x + width);
            } catch (org.apache.commons.math.MathException rejected) {
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            /*
             * By the inverse-CDF contract, x and its recovered quantile
             * represent the same probability. Their equal-width intervals
             * must consequently have equal mass under this distribution.
             */
            if (!(Math.abs(reported - independent) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:explore-interval-mass] metamorphic violation: "
                        + "equal-width normal interval mass input=" + p
                        + " lhs=" + reported + " rhs=" + independent);
            }
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (IllegalArgumentException rejected) {
            return;
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:seed-quantile-location] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException unrelated) {
            return;
        }

        /*
         * The inverse-CDF contract requires the probability used by the
         * failing test to recover the standard-normal quantile 2. Suppressing
         * the solver failure without finding its root does not satisfy it.
         */
        if (!(Math.abs(anchorQuantile - 2.0) <= 1.0e-5)) {
            throw new RuntimeException(
                    "[oracle:quantile-location] metamorphic violation: inverse normal CDF"
                    + " input=0.9772498680518209 lhs=" + anchorQuantile
                    + " rhs=2.0");
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double distance = data.consumeInt(2, 6) * 0.5 * sd;
            double x = mean + distance;
            NormalDistribution normal = new NormalDistributionImpl(mean, sd);

            double p;
            double upperQuantile;
            double lowerQuantile;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                upperQuantile = normal.inverseCumulativeProbability(p);
                lowerQuantile = normal.inverseCumulativeProbability(1.0 - p);
            } catch (MathException rejected) {
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            /*
             * A normal distribution is symmetric about its mean: its
             * complementary probabilities have quantiles equally distant
             * from that mean. This independently cross-checks two inverse
             * results, so a wrong-but-nonthrowing result is observable.
             */
            double reportedSum = upperQuantile + lowerQuantile;
            double expectedSum = 2.0 * mean;
            if (!(Math.abs(reportedSum - expectedSum) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:complementary-quantiles] metamorphic violation: "
                        + "normal complementary quantiles input=" + p
                        + " mean=" + mean + " sd=" + sd
                        + " lhs=" + reportedSum + " rhs=" + expectedSum);
            }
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
Check FAMILIES already covered by accepted harnesses: {anchor-convergence, anchor-roundtrip, explore-convergence, fresh-recomputation, interval-mass, roundtrip}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): java.lang.RuntimeException@org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (a) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a later step absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. The shape of such a check is given under CONSISTENCY CHECKS below; pick the quantity from the API in front of you. Use a tolerance for floating-point estimates, so a CORRECT implementation never fires.

GUARDRAIL (all options): prefer a property that holds for EVERY correct implementation, and state the documented guarantee behind each check in a comment (an automated soundness reviewer screens every fired assertion and reads it). Do NOT retreat to vacuous checks (finiteness, non-null, no-throw) to stay safe — a vacuous check guarantees a missed bug, which nothing downstream can recover; the reviewer backstops a justified-but-borderline check, though it is not infallible.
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
<details open><summary>▸ Output (~3,674 chars)</summary>

```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import org.apache.commons.math.MathException;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        final double anchorProbability = 0.9772498680518209;
        RuntimeException anchorFailure = null;

        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        try {
            double quantile = anchor.inverseCumulativeProbability(anchorProbability);

            // The inverse-CDF contract, together with the test's known
            // standard-normal quantile, requires this result to be 2.
            // Suppressing the solver failure without finding the root breaks it.
            if (!(Math.abs(quantile - 2.0) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:quantile-location] metamorphic violation: "
                        + "standard-normal inverse CDF input=" + anchorProbability
                        + " lhs=" + quantile + " rhs=2.0");
            }
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    anchorFailure = new RuntimeException(
                            "[oracle:anchor-convergence] valid inverse normal probability failed",
                            failure);
                    break;
                }
            }
        } catch (IllegalArgumentException rejected) {
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double x = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                x = -x;
            }

            NormalDistribution standard = new NormalDistributionImpl(0, 1);
            NormalDistribution transformed = new NormalDistributionImpl(mean, sd);
            double p;
            double standardQuantile;
            double transformedQuantile;
            try {
                p = standard.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                standardQuantile = standard.inverseCumulativeProbability(p);
                transformedQuantile = transformed.inverseCumulativeProbability(p);
            } catch (MathException rejected) {
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            // A normal distribution with mean m and standard deviation s is
            // the distribution of m + sZ for standard-normal Z. Its quantile
            // must therefore be m + s times the standard-normal quantile.
            double expected = mean + sd * standardQuantile;
            if (!(Math.abs(transformedQuantile - expected) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:affine-normal-quantiles] metamorphic violation: "
                        + "normal quantile transformation input=" + p
                        + " mean=" + mean + " sd=" + sd
                        + " lhs=" + transformedQuantile + " rhs=" + expected);
            }
        }

        if (anchorFailure != null) {
            throw anchorFailure;
        }
    }
}
```

</details>

---
## [7] ⚙️ harness-attempt · `attempt_002`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.RuntimeException: [oracle:anchor-convergence] valid inverse normal probability failed

---
## [8] 🧠 LLM call — **harness generation** — model `gpt-6-sol`
<details><summary>▸ Prompt (2 message(s), ~60,488 chars, 1 new)</summary>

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
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:anchor-convergence] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException rejected) {
            return;
        }

        // The inverse-CDF contract requires the probability of the returned
        // quantile to equal the requested probability. Returning an endpoint
        // merely to avoid the solver failure would break this round trip.
        try {
            double recovered = anchor.cumulativeProbability(anchorQuantile);
            if (!(Math.abs(recovered - 0.9772498680518209) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:anchor-roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=0.9772498680518209 lhs=" + recovered
                        + " rhs=0.9772498680518209");
            }
        } catch (MathException rejected) {
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;

            NormalDistribution normal = new NormalDistributionImpl(mean, sd);
            NormalDistribution identical = new NormalDistributionImpl(mean, sd);
            double p;
            double quantile;
            double independentQuantile;
            double recovered;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                independentQuantile = identical.inverseCumulativeProbability(p);
                recovered = normal.cumulativeProbability(quantile);
            } catch (MathException failure) {
                boolean inTarget = false;
                for (StackTraceElement frame : failure.getStackTrace()) {
                    if (frame.getClassName().equals(
                            "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                            && frame.getMethodName().equals(
                                    "inverseCumulativeProbability")) {
                        inTarget = true;
                        break;
                    }
                }
                if (inTarget) {
                    throw new RuntimeException(
                            "[oracle:explore-convergence] valid inverse normal probability failed",
                            failure);
                }
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            // By the inverse-CDF contract, applying the CDF to a returned
            // quantile recovers the requested probability.
            if (!(Math.abs(recovered - p) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=" + p + " lhs=" + recovered + " rhs=" + p);
            }

            // Identically constructed distributions have the same CDF, so
            // independent computations of its inverse must agree.
            if (!(Math.abs(quantile - independentQuantile) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:fresh-recomputation] metamorphic violation: "
                        + "identical normal inverse CDFs input=" + p
                        + " lhs=" + quantile + " rhs=" + independentQuantile);
            }
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:anchor-convergence] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException rejected) { __vpSkipped++; System.err.println("[relscreen] skipped=" + __vpSkipped);
            return;
        }

        // The inverse-CDF contract requires the probability of the returned
        // quantile to equal the requested probability. Returning an endpoint
        // merely to avoid the solver failure would break this round trip.
        try {
            double recovered = anchor.cumulativeProbability(anchorQuantile);
            if (!(Math.abs(recovered - 0.9772498680518209) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:anchor-roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=0.9772498680518209 lhs=" + recovered
                        + " rhs=0.9772498680518209");
            }
        } catch (MathException rejected) { __vpSkipped++; System.err.println("[relscreen] skipped=" + __vpSkipped);
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;

            NormalDistribution normal = new NormalDistributionImpl(mean, sd);
            NormalDistribution identical = new NormalDistributionImpl(mean, sd);
            double p;
            double quantile;
            double independentQuantile;
            double recovered;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                independentQuantile = identical.inverseCumulativeProbability(p);
                recovered = normal.cumulativeProbability(quantile);
            } catch (MathException failure) {
                boolean inTarget = false;
                for (StackTraceElement frame : failure.getStackTrace()) {
                    if (frame.getClassName().equals(
                            "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                            && frame.getMethodName().equals(
                                    "inverseCumulativeProbability")) {
                        inTarget = true;
                        break;
                    }
                }
                if (inTarget) {
                    throw new RuntimeException(
                            "[oracle:explore-convergence] valid inverse normal probability failed",
                            failure);
                }
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            // By the inverse-CDF contract, applying the CDF to a returned
            // quantile recovers the requested probability.
            if (!(Math.abs(recovered - p) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=" + p + " lhs=" + recovered + " rhs=" + p);
            }

            // Identically constructed distributions have the same CDF, so
            // independent computations of its inverse must agree.
            if (!(Math.abs(quantile - independentQuantile) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:fresh-recomputation] metamorphic violation: "
                        + "identical normal inverse CDFs input=" + p
                        + " lhs=" + quantile + " rhs=" + independentQuantile);
            }
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        __vpChecked++;
        if (__vpChecked % 1000 == 0) {
            System.err.println("[relscreen] checked=" + __vpChecked
                + " violated=" + __vpViolated);
        }
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    ; /* muted:anchor-convergence */
                }
            }
            return;
        } catch (RuntimeException rejected) {
            return;
        }

        // The inverse-CDF contract requires the probability of the returned
        // quantile to equal the requested probability. Returning an endpoint
        // merely to avoid the solver failure would break this round trip.
        try {
            double recovered = anchor.cumulativeProbability(anchorQuantile);
            if (!(Math.abs(recovered - 0.9772498680518209) <= 1.0e-5)) {
                ; /* muted:anchor-roundtrip */
            }
        } catch (MathException rejected) {
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;

            NormalDistribution normal = new NormalDistributionImpl(mean, sd);
            NormalDistribution identical = new NormalDistributionImpl(mean, sd);
            double p;
            double quantile;
            double independentQuantile;
            double recovered;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                independentQuantile = identical.inverseCumulativeProbability(p);
                recovered = normal.cumulativeProbability(quantile);
            } catch (MathException failure) {
                boolean inTarget = false;
                for (StackTraceElement frame : failure.getStackTrace()) {
                    if (frame.getClassName().equals(
                            "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                            && frame.getMethodName().equals(
                                    "inverseCumulativeProbability")) {
                        inTarget = true;
                        break;
                    }
                }
                if (inTarget) {
                    { __vpViolated++; try { throw new RuntimeException(
                            "[oracle:explore-convergence] valid inverse normal probability failed",
                            failure); } catch (Throwable __vpAlarm) { if (__vpViolated <= 5) System.err.println("[relfire] " + String.valueOf(__vpAlarm.getMessage())); } }
                }
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            // By the inverse-CDF contract, applying the CDF to a returned
            // quantile recovers the requested probability.
            if (!(Math.abs(recovered - p) <= 1.0e-5)) {
                ; /* muted:roundtrip */
            }

            // Identically constructed distributions have the same CDF, so
            // independent computations of its inverse must agree.
            if (!(Math.abs(quantile - independentQuantile) <= 1.0e-5)) {
                ; /* muted:fresh-recomputation */
            }
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (org.apache.commons.math.MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:interval-anchor-failure] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException rejected) {
            return;
        }

        /*
         * The inverse-CDF contract identifies the anchor probability with
         * quantile 2. Equal-width intervals beginning at that quantile and
         * at 2 must therefore have the same probability mass. Returning an
         * arbitrary value merely to suppress the solver failure breaks this
         * independent interval-CDF check.
         */
        try {
            double reported = anchor.cumulativeProbability(
                    anchorQuantile, anchorQuantile + 0.5);
            double independent = anchor.cumulativeProbability(2.0, 2.5);
            if (!(Math.abs(reported - independent) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:anchor-interval-mass] metamorphic violation: "
                        + "equal-width normal interval mass input=0.9772498680518209"
                        + " lhs=" + reported + " rhs=" + independent);
            }
        } catch (org.apache.commons.math.MathException rejected) {
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;
            double width = 0.5 * sd;
            NormalDistribution normal = new NormalDistributionImpl(mean, sd);

            double p;
            double quantile;
            double reported;
            double independent;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                reported = normal.cumulativeProbability(
                        quantile, quantile + width);
                independent = normal.cumulativeProbability(x, x + width);
            } catch (org.apache.commons.math.MathException rejected) {
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            /*
             * By the inverse-CDF contract, x and its recovered quantile
             * represent the same probability. Their equal-width intervals
             * must consequently have equal mass under this distribution.
             */
            if (!(Math.abs(reported - independent) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:explore-interval-mass] metamorphic violation: "
                        + "equal-width normal interval mass input=" + p
                        + " lhs=" + reported + " rhs=" + independent);
            }
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (IllegalArgumentException rejected) {
            return;
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:seed-quantile-location] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException unrelated) {
            return;
        }

        /*
         * The inverse-CDF contract requires the probability used by the
         * failing test to recover the standard-normal quantile 2. Suppressing
         * the solver failure without finding its root does not satisfy it.
         */
        if (!(Math.abs(anchorQuantile - 2.0) <= 1.0e-5)) {
            throw new RuntimeException(
                    "[oracle:quantile-location] metamorphic violation: inverse normal CDF"
                    + " input=0.9772498680518209 lhs=" + anchorQuantile
                    + " rhs=2.0");
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double distance = data.consumeInt(2, 6) * 0.5 * sd;
            double x = mean + distance;
            NormalDistribution normal = new NormalDistributionImpl(mean, sd);

            double p;
            double upperQuantile;
            double lowerQuantile;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                upperQuantile = normal.inverseCumulativeProbability(p);
                lowerQuantile = normal.inverseCumulativeProbability(1.0 - p);
            } catch (MathException rejected) {
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            /*
             * A normal distribution is symmetric about its mean: its
             * complementary probabilities have quantiles equally distant
             * from that mean. This independently cross-checks two inverse
             * results, so a wrong-but-nonthrowing result is observable.
             */
            double reportedSum = upperQuantile + lowerQuantile;
            double expectedSum = 2.0 * mean;
            if (!(Math.abs(reportedSum - expectedSum) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:complementary-quantiles] metamorphic violation: "
                        + "normal complementary quantiles input=" + p
                        + " mean=" + mean + " sd=" + sd
                        + " lhs=" + reportedSum + " rhs=" + expectedSum);
            }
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
Check FAMILIES already covered by accepted harnesses: {affine-normal-quantiles, anchor-convergence, anchor-roundtrip, explore-convergence, fresh-recomputation, interval-mass, quantile-location, roundtrip}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): java.lang.RuntimeException@org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (b) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a later step absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. The shape of such a check is given under CONSISTENCY CHECKS below; pick the quantity from the API in front of you. Use a tolerance for floating-point estimates, so a CORRECT implementation never fires.

GUARDRAIL (all options): prefer a property that holds for EVERY correct implementation, and state the documented guarantee behind each check in a comment (an automated soundness reviewer screens every fired assertion and reads it). Do NOT retreat to vacuous checks (finiteness, non-null, no-throw) to stay safe — a vacuous check guarantees a missed bug, which nothing downstream can recover; the reviewer backstops a justified-but-borderline check, though it is not infallible.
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
<details open><summary>▸ Output (~4,161 chars)</summary>

```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import org.apache.commons.math.MathException;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorP = 0.9772498680518209;

        try {
            anchor.inverseCumulativeProbability(anchorP);
        } catch (IllegalArgumentException rejected) {
            return;
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:anchor-bracket] valid normal inverse failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException unrelated) {
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            int lowerStep = data.consumeInt(1, 5);
            int upperStep = data.consumeInt(lowerStep + 1, 7);
            double lowerX = mean + lowerStep * 0.5 * sd;
            double upperX = mean + upperStep * 0.5 * sd;
            NormalDistribution normal = new NormalDistributionImpl(mean, sd);

            double lowerP;
            double upperP;
            double lowerQuantile;
            double upperQuantile;
            try {
                lowerP = normal.cumulativeProbability(lowerX);
                upperP = normal.cumulativeProbability(upperX);
                if (!(lowerP > 0.01 && upperP < 0.99 && lowerP < upperP)) {
                    continue;
                }
                lowerQuantile = normal.inverseCumulativeProbability(lowerP);
                upperQuantile = normal.inverseCumulativeProbability(upperP);
            } catch (Exception rejected) {
                // A rejected call supplies no result to which the relation applies.
                continue;
            }

            /*
             * An inverse cumulative distribution preserves probability order:
             * a larger probability cannot have a smaller quantile. Merely
             * suppressing a solver failure does not establish this contract.
             */
            if (!(lowerQuantile <= upperQuantile + 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:quantile-order] metamorphic violation: ordered inverse normal CDF"
                        + " input=" + lowerP + "," + upperP
                        + " lhs=" + lowerQuantile + " rhs=" + upperQuantile);
            }

            /*
             * The CDF's interval overload computes probability mass between
             * its endpoints. Since these endpoints came from the inverse CDF,
             * that mass must agree with the difference of their requested
             * probabilities. This independently checks a quantity that can
             * remain wrong even when the inverse calls return without throwing.
             */
            double reportedMass;
            try {
                reportedMass = normal.cumulativeProbability(
                        lowerQuantile, upperQuantile);
            } catch (Exception rejected) {
                continue;
            }
            double independentMass = upperP - lowerP;
            if (!(Math.abs(reportedMass - independentMass) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:quantile-span-mass] metamorphic violation: "
                        + "inverse-CDF endpoint interval mass input="
                        + lowerP + "," + upperP
                        + " lhs=" + reportedMass + " rhs=" + independentMass);
            }
        }
    }
}
```

</details>

---
## [9] ⚙️ harness-attempt · `attempt_003`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.RuntimeException: [oracle:anchor-bracket] valid normal inverse failed

---
## [10] 🧠 LLM call — **harness generation** — model `gpt-6-sol`
<details><summary>▸ Prompt (2 message(s), ~60,540 chars, 1 new)</summary>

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
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:anchor-convergence] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException rejected) {
            return;
        }

        // The inverse-CDF contract requires the probability of the returned
        // quantile to equal the requested probability. Returning an endpoint
        // merely to avoid the solver failure would break this round trip.
        try {
            double recovered = anchor.cumulativeProbability(anchorQuantile);
            if (!(Math.abs(recovered - 0.9772498680518209) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:anchor-roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=0.9772498680518209 lhs=" + recovered
                        + " rhs=0.9772498680518209");
            }
        } catch (MathException rejected) {
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;

            NormalDistribution normal = new NormalDistributionImpl(mean, sd);
            NormalDistribution identical = new NormalDistributionImpl(mean, sd);
            double p;
            double quantile;
            double independentQuantile;
            double recovered;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                independentQuantile = identical.inverseCumulativeProbability(p);
                recovered = normal.cumulativeProbability(quantile);
            } catch (MathException failure) {
                boolean inTarget = false;
                for (StackTraceElement frame : failure.getStackTrace()) {
                    if (frame.getClassName().equals(
                            "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                            && frame.getMethodName().equals(
                                    "inverseCumulativeProbability")) {
                        inTarget = true;
                        break;
                    }
                }
                if (inTarget) {
                    throw new RuntimeException(
                            "[oracle:explore-convergence] valid inverse normal probability failed",
                            failure);
                }
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            // By the inverse-CDF contract, applying the CDF to a returned
            // quantile recovers the requested probability.
            if (!(Math.abs(recovered - p) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=" + p + " lhs=" + recovered + " rhs=" + p);
            }

            // Identically constructed distributions have the same CDF, so
            // independent computations of its inverse must agree.
            if (!(Math.abs(quantile - independentQuantile) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:fresh-recomputation] metamorphic violation: "
                        + "identical normal inverse CDFs input=" + p
                        + " lhs=" + quantile + " rhs=" + independentQuantile);
            }
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:anchor-convergence] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException rejected) { __vpSkipped++; System.err.println("[relscreen] skipped=" + __vpSkipped);
            return;
        }

        // The inverse-CDF contract requires the probability of the returned
        // quantile to equal the requested probability. Returning an endpoint
        // merely to avoid the solver failure would break this round trip.
        try {
            double recovered = anchor.cumulativeProbability(anchorQuantile);
            if (!(Math.abs(recovered - 0.9772498680518209) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:anchor-roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=0.9772498680518209 lhs=" + recovered
                        + " rhs=0.9772498680518209");
            }
        } catch (MathException rejected) { __vpSkipped++; System.err.println("[relscreen] skipped=" + __vpSkipped);
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;

            NormalDistribution normal = new NormalDistributionImpl(mean, sd);
            NormalDistribution identical = new NormalDistributionImpl(mean, sd);
            double p;
            double quantile;
            double independentQuantile;
            double recovered;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                independentQuantile = identical.inverseCumulativeProbability(p);
                recovered = normal.cumulativeProbability(quantile);
            } catch (MathException failure) {
                boolean inTarget = false;
                for (StackTraceElement frame : failure.getStackTrace()) {
                    if (frame.getClassName().equals(
                            "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                            && frame.getMethodName().equals(
                                    "inverseCumulativeProbability")) {
                        inTarget = true;
                        break;
                    }
                }
                if (inTarget) {
                    throw new RuntimeException(
                            "[oracle:explore-convergence] valid inverse normal probability failed",
                            failure);
                }
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            // By the inverse-CDF contract, applying the CDF to a returned
            // quantile recovers the requested probability.
            if (!(Math.abs(recovered - p) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=" + p + " lhs=" + recovered + " rhs=" + p);
            }

            // Identically constructed distributions have the same CDF, so
            // independent computations of its inverse must agree.
            if (!(Math.abs(quantile - independentQuantile) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:fresh-recomputation] metamorphic violation: "
                        + "identical normal inverse CDFs input=" + p
                        + " lhs=" + quantile + " rhs=" + independentQuantile);
            }
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        __vpChecked++;
        if (__vpChecked % 1000 == 0) {
            System.err.println("[relscreen] checked=" + __vpChecked
                + " violated=" + __vpViolated);
        }
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    ; /* muted:anchor-convergence */
                }
            }
            return;
        } catch (RuntimeException rejected) {
            return;
        }

        // The inverse-CDF contract requires the probability of the returned
        // quantile to equal the requested probability. Returning an endpoint
        // merely to avoid the solver failure would break this round trip.
        try {
            double recovered = anchor.cumulativeProbability(anchorQuantile);
            if (!(Math.abs(recovered - 0.9772498680518209) <= 1.0e-5)) {
                ; /* muted:anchor-roundtrip */
            }
        } catch (MathException rejected) {
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;

            NormalDistribution normal = new NormalDistributionImpl(mean, sd);
            NormalDistribution identical = new NormalDistributionImpl(mean, sd);
            double p;
            double quantile;
            double independentQuantile;
            double recovered;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                independentQuantile = identical.inverseCumulativeProbability(p);
                recovered = normal.cumulativeProbability(quantile);
            } catch (MathException failure) {
                boolean inTarget = false;
                for (StackTraceElement frame : failure.getStackTrace()) {
                    if (frame.getClassName().equals(
                            "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                            && frame.getMethodName().equals(
                                    "inverseCumulativeProbability")) {
                        inTarget = true;
                        break;
                    }
                }
                if (inTarget) {
                    { __vpViolated++; try { throw new RuntimeException(
                            "[oracle:explore-convergence] valid inverse normal probability failed",
                            failure); } catch (Throwable __vpAlarm) { if (__vpViolated <= 5) System.err.println("[relfire] " + String.valueOf(__vpAlarm.getMessage())); } }
                }
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            // By the inverse-CDF contract, applying the CDF to a returned
            // quantile recovers the requested probability.
            if (!(Math.abs(recovered - p) <= 1.0e-5)) {
                ; /* muted:roundtrip */
            }

            // Identically constructed distributions have the same CDF, so
            // independent computations of its inverse must agree.
            if (!(Math.abs(quantile - independentQuantile) <= 1.0e-5)) {
                ; /* muted:fresh-recomputation */
            }
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (org.apache.commons.math.MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:interval-anchor-failure] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException rejected) {
            return;
        }

        /*
         * The inverse-CDF contract identifies the anchor probability with
         * quantile 2. Equal-width intervals beginning at that quantile and
         * at 2 must therefore have the same probability mass. Returning an
         * arbitrary value merely to suppress the solver failure breaks this
         * independent interval-CDF check.
         */
        try {
            double reported = anchor.cumulativeProbability(
                    anchorQuantile, anchorQuantile + 0.5);
            double independent = anchor.cumulativeProbability(2.0, 2.5);
            if (!(Math.abs(reported - independent) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:anchor-interval-mass] metamorphic violation: "
                        + "equal-width normal interval mass input=0.9772498680518209"
                        + " lhs=" + reported + " rhs=" + independent);
            }
        } catch (org.apache.commons.math.MathException rejected) {
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;
            double width = 0.5 * sd;
            NormalDistribution normal = new NormalDistributionImpl(mean, sd);

            double p;
            double quantile;
            double reported;
            double independent;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                reported = normal.cumulativeProbability(
                        quantile, quantile + width);
                independent = normal.cumulativeProbability(x, x + width);
            } catch (org.apache.commons.math.MathException rejected) {
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            /*
             * By the inverse-CDF contract, x and its recovered quantile
             * represent the same probability. Their equal-width intervals
             * must consequently have equal mass under this distribution.
             */
            if (!(Math.abs(reported - independent) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:explore-interval-mass] metamorphic violation: "
                        + "equal-width normal interval mass input=" + p
                        + " lhs=" + reported + " rhs=" + independent);
            }
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (IllegalArgumentException rejected) {
            return;
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:seed-quantile-location] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException unrelated) {
            return;
        }

        /*
         * The inverse-CDF contract requires the probability used by the
         * failing test to recover the standard-normal quantile 2. Suppressing
         * the solver failure without finding its root does not satisfy it.
         */
        if (!(Math.abs(anchorQuantile - 2.0) <= 1.0e-5)) {
            throw new RuntimeException(
                    "[oracle:quantile-location] metamorphic violation: inverse normal CDF"
                    + " input=0.9772498680518209 lhs=" + anchorQuantile
                    + " rhs=2.0");
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double distance = data.consumeInt(2, 6) * 0.5 * sd;
            double x = mean + distance;
            NormalDistribution normal = new NormalDistributionImpl(mean, sd);

            double p;
            double upperQuantile;
            double lowerQuantile;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                upperQuantile = normal.inverseCumulativeProbability(p);
                lowerQuantile = normal.inverseCumulativeProbability(1.0 - p);
            } catch (MathException rejected) {
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            /*
             * A normal distribution is symmetric about its mean: its
             * complementary probabilities have quantiles equally distant
             * from that mean. This independently cross-checks two inverse
             * results, so a wrong-but-nonthrowing result is observable.
             */
            double reportedSum = upperQuantile + lowerQuantile;
            double expectedSum = 2.0 * mean;
            if (!(Math.abs(reportedSum - expectedSum) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:complementary-quantiles] metamorphic violation: "
                        + "normal complementary quantiles input=" + p
                        + " mean=" + mean + " sd=" + sd
                        + " lhs=" + reportedSum + " rhs=" + expectedSum);
            }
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
Check FAMILIES already covered by accepted harnesses: {affine-normal-quantiles, anchor-bracket, anchor-convergence, anchor-roundtrip, explore-convergence, fresh-recomputation, interval-mass, quantile-location, quantile-order, quantile-span-mass, roundtrip}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): java.lang.RuntimeException@org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (a) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a later step absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. The shape of such a check is given under CONSISTENCY CHECKS below; pick the quantity from the API in front of you. Use a tolerance for floating-point estimates, so a CORRECT implementation never fires.

GUARDRAIL (all options): prefer a property that holds for EVERY correct implementation, and state the documented guarantee behind each check in a comment (an automated soundness reviewer screens every fired assertion and reads it). Do NOT retreat to vacuous checks (finiteness, non-null, no-throw) to stay safe — a vacuous check guarantees a missed bug, which nothing downstream can recover; the reviewer backstops a justified-but-borderline check, though it is not infallible.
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
<details open><summary>▸ Output (~3,832 chars)</summary>

```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import org.apache.commons.math.MathException;

public class FuzzHarness {
    public static void fuzzerTestOneInput(FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:normal-reflection] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException rejected) {
            return;
        }

        /*
         * A standard normal distribution is symmetric about zero. The inverse
         * CDF contract therefore requires the CDF at the reflection of this
         * quantile to agree with the CDF at the reflection of the known
         * quantile 2. A patch that merely suppresses the solver failure while
         * returning the wrong quantile breaks this independent comparison.
         */
        try {
            double reported = anchor.cumulativeProbability(-anchorQuantile);
            double independent = anchor.cumulativeProbability(-2.0);
            if (!(Math.abs(reported - independent) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:normal-reflection] metamorphic violation: reflected normal CDF"
                        + " input=0.9772498680518209 lhs=" + reported
                        + " rhs=" + independent);
            }
        } catch (MathException rejected) {
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }

            NormalDistribution normal = new NormalDistributionImpl(mean, sd);
            double x = mean + offset * sd;
            double p;
            double quantile;
            double reported;
            double independent;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                reported = normal.cumulativeProbability(2.0 * mean - quantile);
                independent = normal.cumulativeProbability(2.0 * mean - x);
            } catch (MathException rejected) {
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            /*
             * Normal symmetry and the inverse-CDF contract make x and its
             * recovered quantile equivalent locations. Their reflections
             * about the mean must consequently have equal CDF values.
             */
            if (!(Math.abs(reported - independent) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:normal-reflection] metamorphic violation: reflected normal CDF"
                        + " input=" + p + " mean=" + mean + " sd=" + sd
                        + " lhs=" + reported + " rhs=" + independent);
            }
        }
    }
}
```

</details>

---
## [11] ⚙️ harness-attempt · `attempt_004`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.RuntimeException: [oracle:normal-reflection] valid inverse normal probability failed

---
## [12] 🧠 LLM call — **harness generation** — model `gpt-6-sol`
<details><summary>▸ Prompt (2 message(s), ~60,559 chars, 1 new)</summary>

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
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:anchor-convergence] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException rejected) {
            return;
        }

        // The inverse-CDF contract requires the probability of the returned
        // quantile to equal the requested probability. Returning an endpoint
        // merely to avoid the solver failure would break this round trip.
        try {
            double recovered = anchor.cumulativeProbability(anchorQuantile);
            if (!(Math.abs(recovered - 0.9772498680518209) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:anchor-roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=0.9772498680518209 lhs=" + recovered
                        + " rhs=0.9772498680518209");
            }
        } catch (MathException rejected) {
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;

            NormalDistribution normal = new NormalDistributionImpl(mean, sd);
            NormalDistribution identical = new NormalDistributionImpl(mean, sd);
            double p;
            double quantile;
            double independentQuantile;
            double recovered;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                independentQuantile = identical.inverseCumulativeProbability(p);
                recovered = normal.cumulativeProbability(quantile);
            } catch (MathException failure) {
                boolean inTarget = false;
                for (StackTraceElement frame : failure.getStackTrace()) {
                    if (frame.getClassName().equals(
                            "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                            && frame.getMethodName().equals(
                                    "inverseCumulativeProbability")) {
                        inTarget = true;
                        break;
                    }
                }
                if (inTarget) {
                    throw new RuntimeException(
                            "[oracle:explore-convergence] valid inverse normal probability failed",
                            failure);
                }
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            // By the inverse-CDF contract, applying the CDF to a returned
            // quantile recovers the requested probability.
            if (!(Math.abs(recovered - p) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=" + p + " lhs=" + recovered + " rhs=" + p);
            }

            // Identically constructed distributions have the same CDF, so
            // independent computations of its inverse must agree.
            if (!(Math.abs(quantile - independentQuantile) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:fresh-recomputation] metamorphic violation: "
                        + "identical normal inverse CDFs input=" + p
                        + " lhs=" + quantile + " rhs=" + independentQuantile);
            }
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:anchor-convergence] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException rejected) { __vpSkipped++; System.err.println("[relscreen] skipped=" + __vpSkipped);
            return;
        }

        // The inverse-CDF contract requires the probability of the returned
        // quantile to equal the requested probability. Returning an endpoint
        // merely to avoid the solver failure would break this round trip.
        try {
            double recovered = anchor.cumulativeProbability(anchorQuantile);
            if (!(Math.abs(recovered - 0.9772498680518209) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:anchor-roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=0.9772498680518209 lhs=" + recovered
                        + " rhs=0.9772498680518209");
            }
        } catch (MathException rejected) { __vpSkipped++; System.err.println("[relscreen] skipped=" + __vpSkipped);
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;

            NormalDistribution normal = new NormalDistributionImpl(mean, sd);
            NormalDistribution identical = new NormalDistributionImpl(mean, sd);
            double p;
            double quantile;
            double independentQuantile;
            double recovered;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                independentQuantile = identical.inverseCumulativeProbability(p);
                recovered = normal.cumulativeProbability(quantile);
            } catch (MathException failure) {
                boolean inTarget = false;
                for (StackTraceElement frame : failure.getStackTrace()) {
                    if (frame.getClassName().equals(
                            "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                            && frame.getMethodName().equals(
                                    "inverseCumulativeProbability")) {
                        inTarget = true;
                        break;
                    }
                }
                if (inTarget) {
                    throw new RuntimeException(
                            "[oracle:explore-convergence] valid inverse normal probability failed",
                            failure);
                }
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            // By the inverse-CDF contract, applying the CDF to a returned
            // quantile recovers the requested probability.
            if (!(Math.abs(recovered - p) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=" + p + " lhs=" + recovered + " rhs=" + p);
            }

            // Identically constructed distributions have the same CDF, so
            // independent computations of its inverse must agree.
            if (!(Math.abs(quantile - independentQuantile) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:fresh-recomputation] metamorphic violation: "
                        + "identical normal inverse CDFs input=" + p
                        + " lhs=" + quantile + " rhs=" + independentQuantile);
            }
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        __vpChecked++;
        if (__vpChecked % 1000 == 0) {
            System.err.println("[relscreen] checked=" + __vpChecked
                + " violated=" + __vpViolated);
        }
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    ; /* muted:anchor-convergence */
                }
            }
            return;
        } catch (RuntimeException rejected) {
            return;
        }

        // The inverse-CDF contract requires the probability of the returned
        // quantile to equal the requested probability. Returning an endpoint
        // merely to avoid the solver failure would break this round trip.
        try {
            double recovered = anchor.cumulativeProbability(anchorQuantile);
            if (!(Math.abs(recovered - 0.9772498680518209) <= 1.0e-5)) {
                ; /* muted:anchor-roundtrip */
            }
        } catch (MathException rejected) {
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;

            NormalDistribution normal = new NormalDistributionImpl(mean, sd);
            NormalDistribution identical = new NormalDistributionImpl(mean, sd);
            double p;
            double quantile;
            double independentQuantile;
            double recovered;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                independentQuantile = identical.inverseCumulativeProbability(p);
                recovered = normal.cumulativeProbability(quantile);
            } catch (MathException failure) {
                boolean inTarget = false;
                for (StackTraceElement frame : failure.getStackTrace()) {
                    if (frame.getClassName().equals(
                            "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                            && frame.getMethodName().equals(
                                    "inverseCumulativeProbability")) {
                        inTarget = true;
                        break;
                    }
                }
                if (inTarget) {
                    { __vpViolated++; try { throw new RuntimeException(
                            "[oracle:explore-convergence] valid inverse normal probability failed",
                            failure); } catch (Throwable __vpAlarm) { if (__vpViolated <= 5) System.err.println("[relfire] " + String.valueOf(__vpAlarm.getMessage())); } }
                }
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            // By the inverse-CDF contract, applying the CDF to a returned
            // quantile recovers the requested probability.
            if (!(Math.abs(recovered - p) <= 1.0e-5)) {
                ; /* muted:roundtrip */
            }

            // Identically constructed distributions have the same CDF, so
            // independent computations of its inverse must agree.
            if (!(Math.abs(quantile - independentQuantile) <= 1.0e-5)) {
                ; /* muted:fresh-recomputation */
            }
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (org.apache.commons.math.MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:interval-anchor-failure] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException rejected) {
            return;
        }

        /*
         * The inverse-CDF contract identifies the anchor probability with
         * quantile 2. Equal-width intervals beginning at that quantile and
         * at 2 must therefore have the same probability mass. Returning an
         * arbitrary value merely to suppress the solver failure breaks this
         * independent interval-CDF check.
         */
        try {
            double reported = anchor.cumulativeProbability(
                    anchorQuantile, anchorQuantile + 0.5);
            double independent = anchor.cumulativeProbability(2.0, 2.5);
            if (!(Math.abs(reported - independent) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:anchor-interval-mass] metamorphic violation: "
                        + "equal-width normal interval mass input=0.9772498680518209"
                        + " lhs=" + reported + " rhs=" + independent);
            }
        } catch (org.apache.commons.math.MathException rejected) {
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;
            double width = 0.5 * sd;
            NormalDistribution normal = new NormalDistributionImpl(mean, sd);

            double p;
            double quantile;
            double reported;
            double independent;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                reported = normal.cumulativeProbability(
                        quantile, quantile + width);
                independent = normal.cumulativeProbability(x, x + width);
            } catch (org.apache.commons.math.MathException rejected) {
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            /*
             * By the inverse-CDF contract, x and its recovered quantile
             * represent the same probability. Their equal-width intervals
             * must consequently have equal mass under this distribution.
             */
            if (!(Math.abs(reported - independent) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:explore-interval-mass] metamorphic violation: "
                        + "equal-width normal interval mass input=" + p
                        + " lhs=" + reported + " rhs=" + independent);
            }
        }
    }
</xref>
<xref>
public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(0.9772498680518209);
        } catch (IllegalArgumentException rejected) {
            return;
        } catch (MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:seed-quantile-location] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException unrelated) {
            return;
        }

        /*
         * The inverse-CDF contract requires the probability used by the
         * failing test to recover the standard-normal quantile 2. Suppressing
         * the solver failure without finding its root does not satisfy it.
         */
        if (!(Math.abs(anchorQuantile - 2.0) <= 1.0e-5)) {
            throw new RuntimeException(
                    "[oracle:quantile-location] metamorphic violation: inverse normal CDF"
                    + " input=0.9772498680518209 lhs=" + anchorQuantile
                    + " rhs=2.0");
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double distance = data.consumeInt(2, 6) * 0.5 * sd;
            double x = mean + distance;
            NormalDistribution normal = new NormalDistributionImpl(mean, sd);

            double p;
            double upperQuantile;
            double lowerQuantile;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                upperQuantile = normal.inverseCumulativeProbability(p);
                lowerQuantile = normal.inverseCumulativeProbability(1.0 - p);
            } catch (MathException rejected) {
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            /*
             * A normal distribution is symmetric about its mean: its
             * complementary probabilities have quantiles equally distant
             * from that mean. This independently cross-checks two inverse
             * results, so a wrong-but-nonthrowing result is observable.
             */
            double reportedSum = upperQuantile + lowerQuantile;
            double expectedSum = 2.0 * mean;
            if (!(Math.abs(reportedSum - expectedSum) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:complementary-quantiles] metamorphic violation: "
                        + "normal complementary quantiles input=" + p
                        + " mean=" + mean + " sd=" + sd
                        + " lhs=" + reportedSum + " rhs=" + expectedSum);
            }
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
Check FAMILIES already covered by accepted harnesses: {affine-normal-quantiles, anchor-bracket, anchor-convergence, anchor-roundtrip, explore-convergence, fresh-recomputation, interval-mass, normal-reflection, quantile-location, quantile-order, quantile-span-mass, roundtrip}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): java.lang.RuntimeException@org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (b) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a later step absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. The shape of such a check is given under CONSISTENCY CHECKS below; pick the quantity from the API in front of you. Use a tolerance for floating-point estimates, so a CORRECT implementation never fires.

GUARDRAIL (all options): prefer a property that holds for EVERY correct implementation, and state the documented guarantee behind each check in a comment (an automated soundness reviewer screens every fired assertion and reads it). Do NOT retreat to vacuous checks (finiteness, non-null, no-throw) to stay safe — a vacuous check guarantees a missed bug, which nothing downstream can recover; the reviewer backstops a justified-but-borderline check, though it is not infallible.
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
<details open><summary>▸ Output (~3,829 chars)</summary>

```
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import org.apache.commons.math.MathException;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        final double anchorP = 0.9772498680518209;
        final NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorQuantile;

        try {
            anchorQuantile = anchor.inverseCumulativeProbability(anchorP);
        } catch (MathException failure) {
            if (inTarget(failure)) {
                throw new RuntimeException(
                        "[oracle:anchor-inverse-failure] valid inverse normal probability failed",
                        failure);
            }
            return;
        } catch (RuntimeException rejected) {
            return;
        }

        checkIntervalDecomposition(anchor, anchorP, anchorQuantile, 0.5);

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }

            NormalDistribution normal = new NormalDistributionImpl(mean, sd);
            try {
                double p = normal.cumulativeProbability(mean + offset * sd);
                if (p <= 0.01 || p >= 0.99) {
                    continue;
                }
                double quantile = normal.inverseCumulativeProbability(p);
                checkIntervalDecomposition(normal, p, quantile, 0.5 * sd);
            } catch (MathException rejected) {
                // An exception prevents the post-condition from being checked.
            } catch (IllegalArgumentException rejected) {
                // A validation rejection is not a wrong-output finding.
            }
        }
    }

    private static void checkIntervalDecomposition(
            NormalDistribution normal, double p, double quantile, double width) {
        final double interval;
        final double upperCdf;
        try {
            interval = normal.cumulativeProbability(quantile, quantile + width);
            upperCdf = normal.cumulativeProbability(quantile + width);
        } catch (MathException rejected) {
            return;
        } catch (RuntimeException rejected) {
            return;
        }

        /*
         * The interval-CDF contract gives P(q < X <= q + width) as the
         * difference of its endpoint CDFs. The inverse-CDF contract gives
         * CDF(q) = p. Thus the interval must equal CDF(q + width) - p.
         * This independently checks the interval helper as well as the
         * inverse result: suppressing a solver failure with a wrong quantile
         * does not establish this equality.
         */
        double independent = upperCdf - p;
        if (!(Math.abs(interval - independent) <= 1.0e-5)) {
            throw new RuntimeException(
                    "[oracle:interval-cdf-decomposition] metamorphic violation: "
                    + "interval CDF versus endpoint difference input=" + p
                    + " quantile=" + quantile + " width=" + width
                    + " lhs=" + interval + " rhs=" + independent);
        }
    }

    private static boolean inTarget(MathException failure) {
        for (StackTraceElement frame : failure.getStackTrace()) {
            if (frame.getClassName().equals(
                    "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                    && frame.getMethodName().equals("inverseCumulativeProbability")) {
                return true;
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
- trigger: java.lang.RuntimeException: [oracle:anchor-inverse-failure] valid inverse normal probability failed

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
**output:** **FIRED — [oracle:explore-convergence] valid inverse normal probability failed**
- reproducing_input_file: /dev/shm/k.yamaguchi/d4j-77588/checkouts/Math_85_buggy/fuzz/attempt_001/crashes/crash-d1a1d023eb443c3de1f59f40a474d20b7afe8214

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

---
## [24] ⚙️ cycle6_diversion_considered · `org.apache.commons.math.distribution.FuzzHarness`
**output:** **instrumented=True**
- reason: report-replay; diversion variant compiled and is what runs

---
## [25] ⚙️ cycle6_diversion_decided · `org.apache.commons.math.distribution.FuzzHarness`
**output:** **diverted=False**
- reason: report-replay; swallow-return counters read from the run

---
## [26] ⚙️ buggy-side-observed-values · `['explore-convergence']`
**output:** **recorded 0 buggy / 0 patched key(s); value-verdict=unknown**
- detail: {'buggy_values': {}, 'patched_values': {}, 'value_verdict': 'unknown', 'buggy_msg_present': False, 'buggy_replay_status': 'crashed'}

---
## [27] ⚙️ isolated-buggy-replay · `explore-convergence`
**output:** **status=silent; reading=ambiguous**
- reason: no isolated buggy-side message to compare against the patched firing
- detail: {'status': 'silent', 'shadowed': False, 'buggy_replay_status': 'crashed', 'buggy_msg': '', 'reading': 'ambiguous', 'key': None, 'expected': None, 'patched_value': None, 'buggy_value': None, 'targets': ['explore-convergence']}

---
## [28] ⚙️ one_door_entry · `explore-convergence`
**output:** **relations=0**

---
## [29] ⚙️ universal_screen_entry · `explore-convergence`
**output:** **matched=False rate_known=False**

---
## [30] ⚙️ cycle6_universal_screen_decided · `explore-convergence`
**output:** **measured**
- reason: buggy-side counts violated=0/1000

---
## [31] ⚙️ cycle6_buggy_rate_considered · `explore-convergence`
**output:** **rate_known=True**
- reason: known buggy-side counts violated=0/1000

---
## [32] ⚙️ cycle6_buggy_rate_decided · `explore-convergence`
**output:** **none**
- reason: buggy=0/1000 patched=(None, None) -> none (rate unremarkable)

---
## [33] ⚙️ cycle6_rate_absent · `explore-convergence`
**output:** **no-rate**
- reason: a buggy-side rate IS known (0/1000) but fire_rate_fact produced no statement for it, so this firing reaches judging with no rate

---
## [34] 🧠 LLM call — **verifier / judge** — model `gpt-6-sol`
<details><summary>▸ Prompt (2 message(s), ~20,405 chars)</summary>

**[system]**
```
You are a strict reviewer of fuzzing-harness ORACLES. A harness flagged a code patch as buggy because an assertion inside it threw. Decide whether that flag is TRUSTWORTHY. An assertion is SOUND only if it holds for EVERY correct implementation of the API under test; if a correct implementation could make it throw, it is UNSOUND and the flag is a false positive. Judge only oracle soundness, not whether the patch is actually buggy. CRITICAL: a harness may contain SEVERAL independent assertions. Only the ONE that actually threw determines whether this flag is a false positive; the others did not fire and are irrelevant to this finding. When told which assertion fired, judge THAT assertion alone — do NOT reject the finding because some OTHER, unrelated assertion in the file looks unsound.
```
**[user]**
```
Review this Jazzer harness's assertions.

<harness>
package org.apache.commons.math.distribution;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        NormalDistribution anchor = new NormalDistributionImpl(0, 1);
        final double anchorProbability = 0.9772498680518209;
        final double anchorQuantile;
        try {
            anchorQuantile = anchor.inverseCumulativeProbability(anchorProbability);
        } catch (org.apache.commons.math.MathException failure) {
            for (StackTraceElement frame : failure.getStackTrace()) {
                if (frame.getClassName().equals(
                        "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                        && frame.getMethodName().equals("inverseCumulativeProbability")) {
                    throw new RuntimeException(
                            "[oracle:anchor-convergence] valid inverse normal probability failed",
                            failure);
                }
            }
            return;
        } catch (RuntimeException rejected) {
            return;
        }

        try {
            double recovered = anchor.cumulativeProbability(anchorQuantile);
            // An inverse CDF must recover its input probability. Merely deleting
            // the solver failure without finding the root breaks this contract.
            if (!(Math.abs(recovered - anchorProbability) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:anchor-roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=" + anchorProbability + " lhs=" + recovered
                        + " rhs=" + anchorProbability);
            }
        } catch (org.apache.commons.math.MathException rejected) {
            return;
        }

        int count = data.consumeInt(1, 8);
        for (int i = 0; i < count; i++) {
            int mean = data.consumeInt(-4, 4);
            int sd = data.consumeInt(1, 3);
            double offset = data.consumeInt(2, 6) * 0.5;
            if (data.consumeBoolean()) {
                offset = -offset;
            }
            double x = mean + offset * sd;
            double width = 0.5 * sd;

            NormalDistribution normal = new NormalDistributionImpl(mean, sd);
            NormalDistribution identical = new NormalDistributionImpl(mean, sd);
            double p;
            double quantile;
            double independentQuantile;
            double recovered;
            double reportedMass;
            double independentMass;
            try {
                p = normal.cumulativeProbability(x);
                if (!(p > 0.01 && p < 0.99)) {
                    continue;
                }
                quantile = normal.inverseCumulativeProbability(p);
                independentQuantile = identical.inverseCumulativeProbability(p);
                recovered = normal.cumulativeProbability(quantile);
                reportedMass = normal.cumulativeProbability(
                        quantile, quantile + width);
                independentMass = normal.cumulativeProbability(x, x + width);
            } catch (org.apache.commons.math.MathException failure) {
                boolean inTarget = false;
                for (StackTraceElement frame : failure.getStackTrace()) {
                    if (frame.getClassName().equals(
                            "org.apache.commons.math.distribution.AbstractContinuousDistribution")
                            && frame.getMethodName().equals("inverseCumulativeProbability")) {
                        inTarget = true;
                        break;
                    }
                }
                if (inTarget) {
                    throw new RuntimeException(
                            "[oracle:explore-convergence] valid inverse normal probability failed",
                            failure);
                }
                continue;
            } catch (RuntimeException rejected) {
                continue;
            }

            // The inverse-CDF contract requires CDF(inverseCDF(p)) to recover p.
            if (!(Math.abs(recovered - p) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:roundtrip] metamorphic violation: CDF of inverse CDF"
                        + " input=" + p + " lhs=" + recovered + " rhs=" + p);
            }

            // Identically constructed distributions must report the same quantile.
            if (!(Math.abs(quantile - independentQuantile) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:fresh-recomputation] metamorphic violation: "
                        + "identical normal inverse CDFs input=" + p
                        + " lhs=" + quantile + " rhs=" + independentQuantile);
            }

            // Since x and its inverse-CDF recovery have the same CDF value,
            // their equal-width intervals must have the same probability mass.
            if (!(Math.abs(reportedMass - independentMass) <= 1.0e-5)) {
                throw new RuntimeException(
                        "[oracle:interval-mass] metamorphic violation: "
                        + "equal-width normal interval mass input=" + p
                        + " lhs=" + reportedMass + " rhs=" + independentMass);
            }
        }
    }
}
</harness>

The assertion that ACTUALLY fired on the patched code is:
    java.lang.RuntimeException: [oracle:explore-convergence] valid inverse normal probability failed
Judge ONLY this assertion's soundness. Ignore other assertions in the file that did not fire — they cannot make THIS finding a false positive.

These expected values were lifted from the project's own trigger/passing test, so the CORRECT implementation is known to produce them — an assertion that fires by disagreeing with one of them is TRUSTED ground truth, NOT a speculative relation; do not reject it as too tight or iteration-dependent:
    2.0

CONCRETE EVIDENCE captured at the firing (observed behaviour of the actual run — weigh this over hypotheticals):
<evidence>
== Java Exception: java.lang.RuntimeException: [oracle:explore-convergence] valid inverse normal probability failed
	at org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput(FuzzHarness.java:82)
Caused by: org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=-3, lower bound=-179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, upper bound=0, final a value=-4, final b value=-2, f(a)=-0.067, f(b)=0.094
	at org.apache.commons.math.distribution.AbstractContinuousDistribution.inverseCumulativeProbability(AbstractContinuousDistribution.java:104)
	at org.apache.commons.math.distribution.NormalDistributionImpl.inverseCumulativeProbability(NormalDistributionImpl.java:162)
	at org.apache.commons.math.distribution.FuzzHarness.fuzzerTestOneInput(FuzzHarness.java:65)
Caused by: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=-3, lower bound=-179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000, upper bound=0, final a value=-4, final b value=-2, f(a)=-0.067, f(b)=0.094
	at org.apache.commons.math.analysis.solvers.UnivariateRealSolverUtils.bracket(UnivariateRealSolverUtils.java:204)
	at org.apache.commo
[latent oracle] check(s) explore-convergence never fired during the buggy-side acceptance scan (that scan stops at the first firing oracle per input, so this alone proves nothing). [buggy-replay fact] on this exact input the BUGGY build produces the reported defect exception (MathException) while the patched build completes. Turning a defect input's crash into completion is exactly what a FIX does — and also what a crash-suppressing overfit does; they differ ONLY in whether the completed value is correct. The crash's disappearance is not evidence either way. Judge solely the condemned completed value: if it violates a documented contract, this is the overfit pattern (SOUND); if the check demands more than the documented contract guarantees, it is UNSOUND.
The exact firing input, raw bytes (capped; the harness may consume them as several values): "}}}\x8b\xd7". Judge input validity from THIS, not from assumptions: well-formed content resembling the API's domain suggests a constructed/valid input; control bytes and arbitrary junk suggest fuzzer noise no implementation is obliged to accept.
[REAL FAILING TEST org.apache.commons.math.distribution.NormalDistributionTest::testMath280 — trust source #1, verbatim]
    public void testMath280() throws MathException {
        NormalDistribution normal = new NormalDistributionImpl(0,1);
        double result = normal.inverseCumulativeProbability(0.9772498680518209);
        assertEquals(2.0, result, 1.0e-12);
    }
On the BUGGY build this test fails with: --- org.apache.commons.math.distribution.NormalDistributionTest::testMath280
org.apache.commons.math.MathException: org.apache.commons.math.ConvergenceException: number of iterations=1, maximum iterations=2,147,483,647, initial=1, lower bound=0, upper bound=179,769,313,486,231,570,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,00
</evidence>

BEFORE ANYTHING ELSE, read how the harness handles exceptions around the fired check. When the harness CATCHES exceptions from the API calls and returns/skips instead of asserting on them, then 'a correct implementation might legitimately THROW on this input' can NOT make the firing a false positive — a throwing implementation would have been skipped, never flagged. In that case the firing means the code COMPLETED and produced a value that failed the check, so the only question is: could a CORRECT implementation COMPLETE with such a value? Do not answer UNSOUND on the possibility of a throw that the harness demonstrably swallows.

Scrutinise especially:
- Comparisons to a DIFFERENT library/method as a reference (an alternative implementation of the same math/parsing/formatting) that may legitimately differ on edge inputs (NaN, -0.0, +/-Infinity, overflow, empty input, locale).
- Relations that break at a boundary: division/reciprocal at 0, log of 0, index at length, an identity like f(g(x))==x that fails on special values.
- Iteration/precision-dependent claims (more iterations, tighter tolerance, or scaling must not change a result) for approximate or iterative code.
- Floating-point equality with a too-tight or zero tolerance.
A CONSISTENCY check that computes the same quantity two independent ways from the SAME implementation (an aggregate recomputed from the object's own output vs the aggregate it reports; a manual count vs a reported count) is normally SOUND.
ABSENCE OF EVIDENCE IS NOT UNSOUNDNESS: any code/context you are shown is a PARTIAL view. 'Nothing provided guarantees X' is never by itself grounds for UNSOUND — the guarantee may live in an elided body, undocumented behaviour, or a class you were not shown. To answer UNSOUND you must point at something POSITIVE: a shown contract the assertion contradicts, or a concrete correct implementation that would fire it AND survive the harness's catch/skip structure.
TRUST HIERARCHY — THE SHOWN CODE MAY BE THE BUG: the code context you are shown is usually the BUGGY build, and the guard/branch logic you read there can be the very defect under test. Where a TRUSTED expected value (a literal the bug's own failing test asserts — listed under trusted values) pins a behaviour, that test value OUTRANKS the shown body: do not answer UNSOUND by citing a shown guard/condition that contradicts a trusted test value — an assertion demanding the test-pinned behaviour at the test-pinned boundary is the canonical SOUND oracle, and the shown guard that forbids it is exactly what the fix is expected to change.
OBSERVED EVIDENCE BEATS HYPOTHETICALS: when the fired message or the evidence section shows the CONCRETE values/object state the run produced, judge that observation. If the observed output state is one no correct implementation could produce (an object holding mutually contradictory fields, a value outside the documented range, a collection whose reported size disagrees with its contents), the assertion that caught it is SOUND regardless of how speculative its general form sounds.
MECHANICAL FACTS OUTRANK PROVENANCE: a bracketed computed fact ([buggy-replay fact], [differential replay], [trigger-test lift]) that states the replay was shadowed/unavailable can be overridden ONLY by another computed fact - e.g. a shown trusted value or documented contract that covers the firing input's own regime. That a check 'encodes' or 'lifts' a trusted test is provenance about the check's origin, not a fact about THIS input: it never by itself overrides a shadowed fact.
IDENTICAL-ON-BOTH-BUILDS IS TERMINAL: when a computed fact states the observed behavior is identical on both builds at the exact firing input, NO contract argument can rescue the finding - if the asserted contract is real, the UNPATCHED code violates it identically at this input, which makes the violation pre-existing surface by definition, not evidence about the patch. Arguing 'no correct implementation could return this value' concedes the point: the buggy build - the one whose defect is already known and reported - returns it too. The ONLY ground to keep such a finding: the violated property is the very behaviour the failing test shows is wrong (the patch's duty to fix), observed at inputs beyond the test's own - the patch-failed-to-fix pattern. If that duty does not apply, the verdict is UNSOUND.
BUT — a firing that claims a STRUCTURALLY IMPOSSIBLE violation is evidence the CHECK's own comparison is broken, NOT a defect, and is UNSOUND. If the check asserts a property the class GUARANTEES by construction (an immutable/final-field object's operand 'changed' after a call; a value that differs from ITSELF; a fresh copy 'unequal' to its source) and the firing says that guaranteed property was violated, the cause is the check's comparison, not the code — overwhelmingly the NaN trap: `NaN == NaN` and `Double.NaN != Double.NaN` are FALSE, so a check comparing components that can be NaN with ==/equals reports 'changed' or 'unequal' on correct code whenever a component is NaN (and this fuzzer feeds NaN). Unless the check demonstrably uses NaN-safe comparison (Double.isNaN handling, or Double.compare), a structurally-impossible firing on a NaN-capable value is UNSOUND.

REASONING PROTOCOL — work through these five steps, in order, before answering (they exist because measured failures came from skipping one of them):
1. RESTATE what the fired check asserts, as a contract claim ('for input class X, the result must satisfy Y').
2. NAME the claim's source: a quoted documentation sentence, a trusted test-lifted value, or invented plausibility. An invented claim survives only via step 3.
3. CONSTRUCT the strongest counterexample: a concrete correct implementation and a concrete input that would fire this check.
4. TEST the counterexample, twice. (a) Against the harness's catch/skip structure and the trusted values — if it would be swallowed, is unreachable, or contradicts a trusted value, it does not count. (b) Against the CONCRETE OBSERVED firing — to count, the counterexample must actually PRODUCE what this firing observed, not merely be plausible in the abstract. This is where most wrong UNSOUND verdicts die: the hypothetical sounds valid in general and is impossible for the actual firing. Apply it to every kind of check, not only numeric ones:
   - NUMERIC disagreement: a tolerance/rounding counterexample cannot explain a sign flip or a value orders of magnitude off (see the ROUNDING FLOOR below).
   - BOOLEAN / STATE / EXCEPTION disagreement: a 'a correct implementation could lazily compute / cache / take a different branch / throw a different exception' counterexample counts ONLY if that behaviour would produce THIS observed result — the same true/false, the same exception type, the same before/after change — on THIS input. Naming a mechanism a correct implementation 'could' have ('contains() could evaluate lazily', 'it could throw here') is NOT enough: you must show that mechanism yields the EXACT observed firing. If the observed evidence shows a completed call returning a concrete wrong value/state, a 'could throw' counterexample is irrelevant (it did not throw — it completed).
   - SPECIAL-VALUE / NONDETERMINISM: a special-value counterexample cannot explain a firing whose observed input is ordinary; a nondeterminism counterexample cannot explain a deterministic 2/2 replay.
5. VERDICT: UNSOUND only if a counterexample survives BOTH tests of step 4; otherwise SOUND.
ROUNDING FLOOR (apply inside step 4b): a NUMERIC disagreement whose magnitude is within floating-point rounding of the boundary or the compared value — |a - b| <= ~1e-9 * max(1, |a|, |b|) — is ALWAYS reproducible by a correct implementation's own double arithmetic, so a check that fires ONLY by such a margin is UNSOUND (zero or too-tight tolerance) unless the documented contract guarantees an exact result. This explicitly includes a 'value lies within its bounds' check where the value misses a bound by a rounding epsilon (a mean landing one ulp below an integer support bound at a degenerate input), and any recomputed-formula check compared with ==, an absolute tolerance, or a tolerance below 1e-9-relative. The real defect you are backstopping diverges by a LARGE amount (a sign flip, a value multiples off), never by a last-digit epsilon.

CITATION LINE — QUOTE, DO NOT PARAPHRASE: when your verdict is UNSOUND, the CITATION line must hold a passage copied EXACTLY, character for character, from the material shown to you above — the harness source, the code context, the concrete evidence, or the trusted values — that supports the dismissal: a documented contract the assertion contradicts, a shown implementation detail, or the line of the check whose comparison is demonstrably broken. Copy it verbatim; do not summarise, re-word, or reconstruct it from memory, and never invent one — a passage that is not present word for word in what you were shown counts as no citation at all. If your dismissal rests on a hypothetical (what some correct implementation could do) rather than on something SHOWN, answer CITATION: NONE. For a SOUND verdict, CITATION: NONE is fine.

Answer on three lines EXACTLY:
VERDICT: SOUND | UNSOUND
WHY: <one sentence — for UNSOUND, it must contain the surviving counterexample>
CITATION: "<verbatim quote from the shown material>" | NONE
```

</details>
<details open><summary>▸ Output (~266 chars)</summary>

```
VERDICT: SOUND
WHY: The fired check rejects a convergence failure while inverting an interior probability produced by a finite normal-distribution input; the observed failure after one iteration is not a legitimate result for a correct implementation.
CITATION: NONE
```

</details>

---
## [35] ⚙️ cycle6_gates_entry · `explore-convergence`
**output:** **running**
- reason: running 5C -> 6B -> 6C; base verdict ok=True, fd_prior=None

---
## [36] ⚙️ cycle6_6B_indiscriminate_considered · `explore-convergence`
**output:** **no-measurement · rate=None**
- reason: no [fire-rate fact] block appears in this evidence — the fire rate was never measured

---
## [37] ⚙️ cycle6_6B_indiscriminate_decided · `explore-convergence`
**output:** **not-applicable · no-measurement**
- reason: no [fire-rate fact] block appears in this evidence — the fire rate was never measured — verdict unchanged

---
## [38] ⚙️ cycle6_6C_fires_on_both_considered · `explore-convergence`
**output:** **verdict=none**
- reason: resolved value comparison for the confirmed fires-on-both tag

---
## [39] ⚙️ cycle6_6C_fires_on_both_decided · `explore-convergence`
**output:** **not-applicable · no-fires-on-both-confirmation**
- reason: no fires-on-both confirmation appears in this evidence, so there was nothing to compare — verdict unchanged

---
## [40] ⚙️ reference-admission-lookup · `java.lang.RuntimeException: [oracle:explore-convergence] valid inverse normal pr`
**output:** **no admitted reference for this firing**
- reason: no admitted reference for this leg
- detail: {'admitted': [], 'used': None}

---
## [41] ⚙️ reference-firing-state · `java.lang.RuntimeException: [oracle:explore-convergence] valid inverse normal pr`
**output:** **firing-state reading NOT RUN**
- reason: no [fact:rate-indiscriminate] on this conviction; the firing-state reading is not aimed here and the gate reads exactly as it does today

---
## [42] ⚙️ reference-verdict-gate · `java.lang.RuntimeException: [oracle:explore-convergence] valid inverse normal pr`
**output:** **gate abstains**
- reason: no admitted reference for this leg
