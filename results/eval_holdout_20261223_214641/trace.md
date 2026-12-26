# Pipeline trace — Lang-45

**Code:** `0ca4db2857673bc69212f0feec5c7ff908045bfc`

**Patch label:** overfitting  *(the patch under analysis is a known-OVERFIT fix — the pipeline is not told this)*

**Outcome:** OVERFIT CAUGHT (a harness fired on the patched build). [evaluated; 5 harness(es) fuzzed on the patched build; campaign converged=True]

79 sequential steps — 8 LLM calls, 71 deterministic. Read top to bottom.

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
<details><summary>▸ output — FailureTest(test_class='org.apache.commons.lang.WordUtilsTest', test_method='testAbbreviate', source (~2,615 chars)</summary>

**output:** 
```json
[
  "FailureTest(test_class='org.apache.commons.lang.WordUtilsTest', test_method='testAbbreviate', source_path='/dev/shm/k.yamaguchi/d4j-77587/checkouts/Lang_45_buggy/src/test/org/apache/commons/lang/WordUtilsTest.java', method_source='    public void testAbbreviate() {\\n        // check null and empty are returned respectively\\n        assertNull(WordUtils.abbreviate(null, 1,-1,\"\"));\\n        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate(\"\", 1,-1,\"\"));\\n\\n        // test upper limit\\n        assertEquals(\"01234\", WordUtils.abbreviate(\"0123456789\", 0,5,\"\"));\\n        assertEquals(\"01234\", WordUtils.abbreviate(\"0123456789\", 5, 2,\"\"));\\n        assertEquals(\"012\", WordUtils.abbreviate(\"012 3456789\", 2, 5,\"\"));\\n        assertEquals(\"012 3\", WordUtils.abbreviate(\"012 3456789\", 5, 2,\"\"));\\n        assertEquals(\"0123456789\", WordUtils.abbreviate(\"0123456789\", 0,-1,\"\"));\\n\\n        // test upper limit + append string\\n        assertEquals(\"01234-\", WordUtils.abbreviate(\"0123456789\", 0,5,\"-\"));\\n        assertEquals(\"01234-\", WordUtils.abbreviate(\"0123456789\", 5, 2,\"-\"));\\n        assertEquals(\"012\", WordUtils.abbreviate(\"012 3456789\", 2, 5, null));\\n        assertEquals(\"012 3\", WordUtils.abbreviate(\"012 3456789\", 5, 2,\"\"));\\n        assertEquals(\"0123456789\", WordUtils.abbreviate(\"0123456789\", 0,-1,\"\"));\\n\\n        // test lower value\\n        assertEquals(\"012\", WordUtils.abbreviate(\"012 3456789\", 0,5, null));\\n        assertEquals(\"01234\", WordUtils.abbreviate(\"01234 56789\", 5, 10, null));\\n        assertEquals(\"01 23 45 67\", WordUtils.abbreviate(\"01 23 45 67 89\", 9, -1, null));\\n        assertEquals(\"01 23 45 6\", WordUtils.abbreviate(\"01 23 45 67 89\", 9, 10, null));\\n        assertEquals(\"0123456789\", WordUtils.abbreviate(\"0123456789\", 15, 20, null));\\n\\n        // test lower value + append\\n        assertEquals(\"012\", WordUtils.abbreviate(\"012 3456789\", 0,5, null));\\n        assertEquals(\"01234-\", WordUtils.abbreviate(\"01234 56789\", 5, 10, \"-\"));\\n        assertEquals(\"01 23 45 67abc\", WordUtils.abbreviate(\"01 23 45 67 89\", 9, -1, \"abc\"));\\n        assertEquals(\"01 23 45 6\", WordUtils.abbreviate(\"01 23 45 67 89\", 9, 10, \"\"));\\n\\n        // others\\n        assertEquals(\"\", WordUtils.abbreviate(\"0123456790\", 0,0,\"\"));\\n        assertEquals(\"\", WordUtils.abbreviate(\" 0123456790\", 0,-1,\"\"));\\n    }', exception_type='java.lang.StringIndexOutOfBoundsException', failure_message=None, support_source=None)"
]
```

</details>

---
## [1] ⚙️ test-context (H1/H2)
**output:** 
```json
[
  {
    "test": "org.apache.commons.lang.WordUtilsTest::testAbbreviate",
    "failure_message": "--- org.apache.commons.lang.WordUtilsTest::testAbbreviate\njava.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10",
    "support_chars": 0
  }
]
```

---
## [2] ⚙️ poc-seed
**output:** 
```json
{
  "source": "stack-frames",
  "seed_lines": {
    "src/java/org/apache/commons/lang/WordUtils.java": [
      629
    ]
  },
  "detail": [
    {
      "frame": "org.apache.commons.lang.WordUtils.abbreviate",
      "file": "src/java/org/apache/commons/lang/WordUtils.java",
      "line": 629
    }
  ]
}
```

---
## [3] ⚙️ analysis (TargetAnalyzer)
<details><summary>▸ output — modified_files": [ (~18,444 chars)</summary>

**output:** 
```json
{
  "modified_files": [
    "src/java/org/apache/commons/lang/WordUtils.java"
  ],
  "patch_text": "",
  "functions": [
    {
      "func_name": "abbreviate",
      "func_signature": "public static String abbreviate(String str, int lower, int upper, String appendToEnd)",
      "func_source": "    public static String abbreviate(String str, int lower, int upper, String appendToEnd) {\n        // initial parameter checks\n        if (str == null) {\n            return null;\n        }\n        if (str.length() == 0) {\n            return StringUtils.EMPTY;\n        }\n\n        // if the lower value is greater than the length of the string,\n        // set to the length of the string\n        // if the upper value is -1 (i.e. no limit) or is greater\n        // than the length of the string, set to the length of the string\n        if (upper == -1 || upper > str.length()) {\n            upper = str.length();\n        }\n        // if upper is less than lower, raise it to lower\n        if (upper < lower) {\n            upper = lower;\n        }\n\n        StringBuffer result = new StringBuffer();\n        int index = StringUtils.indexOf(str, \" \", lower);\n        if (index == -1) {\n            result.append(str.substring(0, upper));\n            // only if abbreviation has occured do we append the appendToEnd value\n            if (upper != str.length()) {\n                result.append(StringUtils.defaultString(appendToEnd));\n            }\n        } else if (index > upper) {\n            result.append(str.substring(0, upper));\n            result.append(StringUtils.defaultString(appendToEnd));\n        } else {\n            result.append(str.substring(0, index));\n            result.append(StringUtils.defaultString(appendToEnd));\n        }\n        return result.toString();\n    }",
      "func_class": "WordUtils",
      "func_class_fq": "org.apache.commons.lang.WordUtils",
      "func_param_types": [
        "String",
        "int",
        "int",
        "String"
      ],
      "fi_name": "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
      "overload_types": [
        [
          "String",
          "int",
          "int",
          "String"
        ]
      ],
      "xrefs": [
        "public void testAbbreviate() {\n        // check null and empty are returned respectively\n        assertNull(WordUtils.abbreviate(null, 1,-1,\"\"));\n        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate(\"\", 1,-1,\"\"));\n\n        // test upper limit\n        assertEquals(\"01234\", WordUtils.abbreviate(\"0123456789\", 0,5,\"\"));\n        assertEquals(\"01234\", WordUtils.abbreviate(\"0123456789\", 5, 2,\"\"));\n        assertEquals(\"012\", WordUtils.abbreviate(\"012 3456789\", 2, 5,\"\"));\n        assertEquals(\"012 3\", WordUtils.abbreviate(\"012 3456789\", 5, 2,\"\"));\n        assertEquals(\"0123456789\", WordUtils.abbreviate(\"0123456789\", 0,-1,\"\"));\n\n        // test upper limit + append string\n        assertEquals(\"01234-\", WordUtils.abbreviate(\"0123456789\", 0,5,\"-\"));\n        assertEquals(\"01234-\", WordUtils.abbreviate(\"0123456789\", 5, 2,\"-\"));\n        assertEquals(\"012\", WordUtils.abbreviate(\"012 3456789\", 2, 5, null));\n        assertEquals(\"012 3\", WordUtils.abbreviate(\"012 3456789\", 5, 2,\"\"));\n        assertEquals(\"0123456789\", WordUtils.abbreviate(\"0123456789\", 0,-1,\"\"));\n\n        // test lower value\n        assertEquals(\"012\", WordUtils.abbreviate(\"012 3456789\", 0,5, null));\n        assertEquals(\"01234\", WordUtils.abbreviate(\"01234 56789\", 5, 10, null));\n        assertEquals(\"01 23 45 67\", WordUtils.abbreviate(\"01 23 45 67 89\", 9, -1, null));\n        assertEquals(\"01 23 45 6\", WordUtils.abbreviate(\"01 23 45 67 89\", 9, 10, null));\n        assertEquals(\"0123456789\", WordUtils.abbreviate(\"0123456789\", 15, 20, null));\n\n        // test lower value + append\n        assertEquals(\"012\", WordUtils.abbreviate(\"012 3456789\", 0,5, null));\n        assertEquals(\"01234-\", WordUtils.abbreviate(\"01234 56789\", 5, 10, \"-\"));\n        assertEquals(\"01 23 45 67abc\", WordUtils.abbreviate(\"01 23 45 67 89\", 9, -1, \"abc\"));\n        assertEquals(\"01 23 45 6\", WordUtils.abbreviate(\"01 23 45 67 89\", 9, 10, \"\"));\n\n        // others\n        assertEquals(\"\", WordUtils.abbreviate(\"0123456790\", 0,0,\"\"));\n        assertEquals(\"\", WordUtils.abbreviate(\" 0123456790\", 0,-1,\"\"));\n    }"
      ],
      "xref_names": [
        "[org.apache.commons.lang.WordUtilsTest].testAbbreviate()"
      ],
      "reachable_edges": [
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[String].length()"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[String].length()"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[String].length()"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[StringBuffer].<init>()"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[String].substring(int,org.apache.commons.lang.WordUtils)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[StringBuffer].append(org.apache.commons.lang.WordUtils)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[String].length()"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[org.apache.commons.lang.StringUtils].defaultString(String)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[StringBuffer].append(String)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[String].substring(int,org.apache.commons.lang.WordUtils)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[StringBuffer].append(org.apache.commons.lang.WordUtils)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[org.apache.commons.lang.StringUtils].defaultString(String)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[StringBuffer].append(String)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[String].substring(int,int)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[StringBuffer].append(org.apache.commons.lang.WordUtils)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[org.apache.commons.lang.StringUtils].defaultString(String)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[StringBuffer].append(String)"
        ],
        [
          "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
          "[StringBuffer].toString()"
        ],
        [
          "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)",
          "[String].length()"
        ],
        [
          "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)",
          "[String].length()"
        ],
        [
          "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)",
          "[String].length()"
        ],
        [
          "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)",
          "[String].indexOf(String,int)"
        ]
      ],
      "reachable_depth": {
        "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)": 0,
        "[String].length()": 1,
        "[StringBuffer].<init>()": 1,
        "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)": 1,
        "[String].substring(int,org.apache.commons.lang.WordUtils)": 1,
        "[StringBuffer].append(org.apache.commons.lang.WordUtils)": 1,
        "[org.apache.commons.lang.StringUtils].defaultString(String)": 1,
        "[StringBuffer].append(String)": 1,
        "[String].substring(int,int)": 1,
        "[StringBuffer].toString()": 1,
        "[String].indexOf(String,int)": 2
      },
      "reachable": [
        "[String].length()",
        "[StringBuffer].<init>()",
        "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)",
        "[String].substring(int,org.apache.commons.lang.WordUtils)",
        "[StringBuffer].append(org.apache.commons.lang.WordUtils)",
        "[org.apache.commons.lang.StringUtils].defaultString(String)",
        "[StringBuffer].append(String)",
        "[String].substring(int,int)",
        "[StringBuffer].toString()",
        "[String].indexOf(String,int)"
      ],
      "related_callees": [
        {
          "name": "length",
          "source_file": "StringUtils.java",
          "signature": "public static int length(String str)",
          "source": "    public static int length(String str) {\n        return str == null ? 0 : str.length();\n    }",
          "is_abstract": false,
          "impls": []
        },
        {
          "name": "indexOf",
          "source_file": "ArrayUtils.java",
          "signature": "public static int indexOf(Object[] array, Object objectToFind)",
          "source": "    public static int indexOf(Object[] array, Object objectToFind) {\n        return indexOf(array, objectToFind, 0);\n    }",
          "is_abstract": false,
          "impls": [
            [
              "ArrayUtils.java",
              "    public static int indexOf(Object[] array, Object objectToFind) {\n        return indexOf(array, objectToFind, 0);\n    }"
            ],
            [
              "ArrayUtils.java",
              "    public static int indexOf(Object[] array, Object objectToFind, int startIndex) {\n        if (array == null) {\n            return INDEX_NOT_FOUND;\n        }\n        if (startIndex < 0) {\n            startIndex = 0;\n        }\n        if (objectToFind == null) {\n            for (int i = startIndex; i < array.length; i++) {\n                if (array[i] == null) {\n                    return i;\n                }\n            }\n        } else {\n            for (int i = startIndex; i < array.length; i++) {\n                if (objectToFind.equals(array[i])) {\n                    return i;\n                }\n            }\n        }\n        return INDEX_NOT_FOUND;\n    }"
            ],
            [
              "ArrayUtils.java",
              "    public static int indexOf(long[] array, long valueToFind) {\n        return indexOf(array, valueToFind, 0);\n    }"
            ],
            [
              "ArrayUtils.java",
              "    public static int indexOf(long[] array, long valueToFind, int startIndex) {\n        if (array == null) {\n            return INDEX_NOT_FOUND;\n        }\n        if (startIndex < 0) {\n            startIndex = 0;\n        }\n        for (int i = startIndex; i < array.length; i++) {\n            if (valueToFind == array[i]) {\n                return i;\n            }\n        }\n        return INDEX_NOT_FOUND;\n    }"
            ]
          ]
        },
        {
          "name": "substring",
          "source_file": "StringUtils.java",
          "signature": "public static String substring(String str, int start)",
          "source": "    public static String substring(String str, int start) {\n        if (str == null) {\n            return null;\n        }\n\n        // handle negatives, which means last n characters\n        if (start < 0) {\n            start = str.length() + start; // remember start is negative\n        }\n\n        if (start < 0) {\n            start = 0;\n        }\n        if (start > str.length()) {\n            return EMPTY;\n        }\n\n        return str.substring(start);\n    }",
          "is_abstract": false,
          "impls": [
            [
              "StringUtils.java",
              "    public static String substring(String str, int start) {\n        if (str == null) {\n            return null;\n        }\n\n        // handle negatives, which means last n characters\n        if (start < 0) {\n            start = str.length() + start; // remember start is negative\n        }\n\n        if (start < 0) {\n            start = 0;\n        }\n        if (start > str.length()) {\n            return EMPTY;\n        }\n\n        return str.substring(start);\n    }"
            ],
            [
              "StringUtils.java",
              "    public static String substring(String str, int start, int end) {\n        if (str == null) {\n            return null;\n        }\n\n        // handle negatives\n        if (end < 0) {\n            end = str.length() + end; // remember end is negative\n        }\n        if (start < 0) {\n            start = str.length() + start; // remember start is negative\n        }\n\n        // check length next\n        if (end > str.length()) {\n            end = str.length();\n        }\n\n        // if start is greater than end, return \"\"\n        if (start > end) {\n            return EMPTY;\n        }\n\n        if (start < 0) {\n            start = 0;\n        }\n        if (end < 0) {\n            end = 0;\n        }\n\n        return str.substring(start, end);\n    }"
            ]
          ]
        },
        {
          "name": "defaultString",
          "source_file": "StringUtils.java",
          "signature": "public static String defaultString(String str)",
          "source": "    public static String defaultString(String str) {\n        return str == null ? EMPTY : str;\n    }",
          "is_abstract": false,
          "impls": [
            [
              "StringUtils.java",
              "    public static String defaultString(String str) {\n        return str == null ? EMPTY : str;\n    }"
            ],
            [
              "StringUtils.java",
              "    public static String defaultString(String str, String defaultStr) {\n        return str == null ? defaultStr : str;\n    }"
            ]
          ]
        },
        {
          "name": "toString",
          "source_file": "ArrayUtils.java",
          "signature": "public static String toString(Object array)",
          "source": "    public static String toString(Object array) {\n        return toString(array, \"{}\");\n    }",
          "is_abstract": false,
          "impls": [
            [
              "ArrayUtils.java",
              "    public static String toString(Object array) {\n        return toString(array, \"{}\");\n    }"
            ],
            [
              "ArrayUtils.java",
              "    public static String toString(Object array, String stringIfNull) {\n        if (array == null) {\n            return stringIfNull;\n        }\n        return new ToStringBuilder(array, ToStringStyle.SIMPLE_STYLE).append(array).toString();\n    }"
            ],
            [
              "BooleanUtils.java",
              "    public static String toString(Boolean bool, String trueString, String falseString, String nullString) {\n        if (bool == null) {\n            return nullString;\n        }\n        return bool.booleanValue() ? trueString : falseString;\n    }"
            ],
            [
              "BooleanUtils.java",
              "    public static String toString(boolean bool, String trueString, String falseString) {\n        return bool ? trueString : falseString;\n    }"
            ]
          ]
        }
      ],
      "field_siblings": []
    }
  ],
  "package": "org.apache.commons.lang",
  "root_cause_reachable": [
    "StringUtils.indexOf",
    "StringUtils.defaultString"
  ],
  "neighbourhood_notes": [],
  "source_imports": [],
  "reachable_edges": [
    [
      "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
      "[String].length()"
    ],
    [
      "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
      "[StringBuffer].<init>()"
    ],
    [
      "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
      "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)"
    ],
    [
      "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
      "[String].substring(int,org.apache.commons.lang.WordUtils)"
    ],
    [
      "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
      "[StringBuffer].append(org.apache.commons.lang.WordUtils)"
    ],
    [
      "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
      "[org.apache.commons.lang.StringUtils].defaultString(String)"
    ],
    [
      "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
      "[StringBuffer].append(String)"
    ],
    [
      "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
      "[String].substring(int,int)"
    ],
    [
      "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)",
      "[StringBuffer].toString()"
    ],
    [
      "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)",
      "[String].length()"
    ],
    [
      "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)",
      "[String].indexOf(String,int)"
    ]
  ],
  "reachable_depth": {
    "[org.apache.commons.lang.WordUtils].abbreviate(String,int,int,String)": 0,
    "[String].length()": 1,
    "[StringBuffer].<init>()": 1,
    "[org.apache.commons.lang.StringUtils].indexOf(String,String,int)": 1,
    "[String].substring(int,org.apache.commons.lang.WordUtils)": 1,
    "[StringBuffer].append(org.apache.commons.lang.WordUtils)": 1,
    "[org.apache.commons.lang.StringUtils].defaultString(String)": 1,
    "[StringBuffer].append(String)": 1,
    "[String].substring(int,int)": 1,
    "[StringBuffer].toString()": 1,
    "[String].indexOf(String,int)": 2
  }
}
```

</details>

---
## [4] 🧠 LLM call — **harness generation** — model `gpt-6-sol`
<details><summary>▸ Prompt (2 message(s), ~30,072 chars)</summary>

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
- Package: `org.apache.commons.lang` (`package org.apache.commons.lang;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Lang_45_buggy`. A patch for the bug shown below is under analysis, but its diff is deliberately NOT shown to you. The functions listed are the ones the bug's failing test implicates (where it throws, or what it calls). Wherever these instructions say "the patched method(s)", "the patched code" or "the patched line", read: these target functions and the fault the failing test exposes in them. Your harness must call those functions so that behaviour is reachable from the fuzz entrypoint.

Patch under analysis: (diff withheld — work from the failing test and the target functions below)

Function `abbreviate`:
<signature>
public static String abbreviate(String str, int lower, int upper, String appendToEnd)
</signature>
<code>
    public static String abbreviate(String str, int lower, int upper, String appendToEnd) {
        // initial parameter checks
        if (str == null) {
            return null;
        }
        if (str.length() == 0) {
            return StringUtils.EMPTY;
        }

        // if the lower value is greater than the length of the string,
        // set to the length of the string
        // if the upper value is -1 (i.e. no limit) or is greater
        // than the length of the string, set to the length of the string
        if (upper == -1 || upper > str.length()) {
            upper = str.length();
        }
        // if upper is less than lower, raise it to lower
        if (upper < lower) {
            upper = lower;
        }

        StringBuffer result = new StringBuffer();
        int index = StringUtils.indexOf(str, " ", lower);
        if (index == -1) {
            result.append(str.substring(0, upper));
            // only if abbreviation has occured do we append the appendToEnd value
            if (upper != str.length()) {
                result.append(StringUtils.defaultString(appendToEnd));
            }
        } else if (index > upper) {
            result.append(str.substring(0, upper));
            result.append(StringUtils.defaultString(appendToEnd));
        } else {
            result.append(str.substring(0, index));
            result.append(StringUtils.defaultString(appendToEnd));
        }
        return result.toString();
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));

        // test lower value + append
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234-", WordUtils.abbreviate("01234 56789", 5, 10, "-"));
        assertEquals("01 23 45 67abc", WordUtils.abbreviate("01 23 45 67 89", 9, -1, "abc"));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, ""));

        // others
        assertEquals("", WordUtils.abbreviate("0123456790", 0,0,""));
        assertEquals("", WordUtils.abbreviate(" 0123456790", 0,-1,""));
    }
</xref>
Methods called by `abbreviate` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="length" from="StringUtils.java">
<signature>
public static int length(String str)
</signature>
<code>
    public static int length(String str) {
        return str == null ? 0 : str.length();
    }
</code>
</callee>
<callee name="indexOf" from="ArrayUtils.java">
<signature>
public static int indexOf(Object[] array, Object objectToFind)
</signature>
<code>
    public static int indexOf(Object[] array, Object objectToFind) {
        return indexOf(array, objectToFind, 0);
    }
</code>
<implementation in="ArrayUtils.java">
    public static int indexOf(Object[] array, Object objectToFind) {
        return indexOf(array, objectToFind, 0);
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(Object[] array, Object objectToFind, int startIndex) {
        if (array == null) {
            return INDEX_NOT_FOUND;
        }
        if (startIndex < 0) {
            startIndex = 0;
        }
        if (objectToFind == null) {
            for (int i = startIndex; i < array.length; i++) {
                if (array[i] == null) {
                    return i;
                }
            }
        } else {
            for (int i = startIndex; i < array.length; i++) {
                if (objectToFind.equals(array[i])) {
                    return i;
                }
            }
        }
        return INDEX_NOT_FOUND;
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(long[] array, long valueToFind) {
        return indexOf(array, valueToFind, 0);
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(long[] array, long valueToFind, int startIndex) {
        if (array == null) {
            return INDEX_NOT_FOUND;
        }
        if (startIndex < 0) {
            startIndex = 0;
        }
        for (int i = startIndex; i < array.length; i++) {
            if (valueToFind == array[i]) {
                return i;
            }
        }
        return INDEX_NOT_FOUND;
    }
</implementation>
</callee>
<callee name="substring" from="StringUtils.java">
<signature>
public static String substring(String str, int start)
</signature>
<code>
    public static String substring(String str, int start) {
        if (str == null) {
            return null;
        }

        // handle negatives, which means last n characters
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        if (start < 0) {
            start = 0;
        }
        if (start > str.length()) {
            return EMPTY;
        }

        return str.substring(start);
    }
</code>
<implementation in="StringUtils.java">
    public static String substring(String str, int start) {
        if (str == null) {
            return null;
        }

        // handle negatives, which means last n characters
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        if (start < 0) {
            start = 0;
        }
        if (start > str.length()) {
            return EMPTY;
        }

        return str.substring(start);
    }
</implementation>
<implementation in="StringUtils.java">
    public static String substring(String str, int start, int end) {
        if (str == null) {
            return null;
        }

        // handle negatives
        if (end < 0) {
            end = str.length() + end; // remember end is negative
        }
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        // check length next
        if (end > str.length()) {
            end = str.length();
        }

        // if start is greater than end, return ""
        if (start > end) {
            return EMPTY;
        }

        if (start < 0) {
            start = 0;
        }
        if (end < 0) {
            end = 0;
        }

        return str.substring(start, end);
    }
</implementation>
</callee>
<callee name="defaultString" from="StringUtils.java">
<signature>
public static String defaultString(String str)
</signature>
<code>
    public static String defaultString(String str) {
        return str == null ? EMPTY : str;
    }
</code>
<implementation in="StringUtils.java">
    public static String defaultString(String str) {
        return str == null ? EMPTY : str;
    }
</implementation>
<implementation in="StringUtils.java">
    public static String defaultString(String str, String defaultStr) {
        return str == null ? defaultStr : str;
    }
</implementation>
</callee>
<callee name="toString" from="ArrayUtils.java">
<signature>
public static String toString(Object array)
</signature>
<code>
    public static String toString(Object array) {
        return toString(array, "{}");
    }
</code>
<implementation in="ArrayUtils.java">
    public static String toString(Object array) {
        return toString(array, "{}");
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static String toString(Object array, String stringIfNull) {
        if (array == null) {
            return stringIfNull;
        }
        return new ToStringBuilder(array, ToStringStyle.SIMPLE_STYLE).append(array).toString();
    }
</implementation>
<implementation in="BooleanUtils.java">
    public static String toString(Boolean bool, String trueString, String falseString, String nullString) {
        if (bool == null) {
            return nullString;
        }
        return bool.booleanValue() ? trueString : falseString;
    }
</implementation>
<implementation in="BooleanUtils.java">
    public static String toString(boolean bool, String trueString, String falseString) {
        return bool ? trueString : falseString;
    }
</implementation>
</callee>

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `WordUtils`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: java.lang.StringIndexOutOfBoundsException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `abbreviate` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself: for each constraint the documentation or the shown code places on an argument or on the receiver, establish it in the harness BEFORE the call rather than hoping the fuzzer satisfies it. For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: java.lang.StringIndexOutOfBoundsException
message: begin 0, end 15, length 10
thrown_at: org.apache.commons.lang.WordUtils.abbreviate(WordUtils.java:629)
</ground_truth_crash>
Trigger lines: numeric argument exceeds the string length in the same call. Mirror these calls and use FuzzedDataProvider to vary the numeric arguments at or beyond the string length:
<key_calls class="org.apache.commons.lang.WordUtilsTest" method="testAbbreviate">
assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));
</key_calls>
<failing_test class="org.apache.commons.lang.WordUtilsTest" method="testAbbreviate">
    public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("01
        // ... (truncated)
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.lang.WordUtilsTest::testAbbreviate
java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.

SAME-NAME OVERLOADS (documented to agree where their docs match — a sibling-agreement check compares them on equivalent inputs):
  capitalize(String str) / (String str, char[] delimiters)
  capitalizeFully(String str) / (String str, char[] delimiters)
  initials(String str) / (String str, char[] delimiters)
  uncapitalize(String str) / (String str, char[] delimiters)
  wrap(String str, int wrapLength) / (String str, int wrapLength, String newLineStr, boolean wrapLongWords)
  wrapText(String str, int lineLength) / (String str, String newLineChars, int lineLength)

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- StringUtils.indexOf
- StringUtils.defaultString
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
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~3,489 chars)</summary>

```
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        String anchor;
        try {
            anchor = WordUtils.abbreviate("0123456789", 15, 20, null);
        } catch (RuntimeException t) {
            if (t instanceof StringIndexOutOfBoundsException) {
                for (StackTraceElement frame : t.getStackTrace()) {
                    if ("org.apache.commons.lang.WordUtils".equals(frame.getClassName())
                            && "abbreviate".equals(frame.getMethodName())) {
                        throw t;
                    }
                }
            }
            return;
        }

        // The test establishes that an upper bound beyond the string's length
        // must return the whole string. Silently skipping the failing branch
        // instead of preserving that result violates this post-condition.
        if (!"0123456789".equals(anchor)) {
            throw new RuntimeException("[oracle:anchor] metamorphic violation: "
                    + "out-of-range bound must retain the whole string input=0123456789"
                    + " lhs=" + anchor + " rhs=0123456789");
        }

        String text = "x" + data.consumeAsciiString(48) + "y";
        int length = text.length();
        int lower = length + data.consumeInt(0, 16);
        int upper = lower + data.consumeInt(0, 16);
        String result;
        try {
            result = WordUtils.abbreviate(text, lower, upper, null);
        } catch (RuntimeException t) {
            if (t instanceof StringIndexOutOfBoundsException) {
                for (StackTraceElement frame : t.getStackTrace()) {
                    if ("org.apache.commons.lang.WordUtils".equals(frame.getClassName())
                            && "abbreviate".equals(frame.getMethodName())) {
                        throw t;
                    }
                }
            }
            return;
        }

        // With lower at or beyond the end, there is no later space at which
        // to abbreviate; the documented example requires the entire string.
        if (!text.equals(result)) {
            throw new RuntimeException("[oracle:bounds] metamorphic violation: "
                    + "no abbreviation beyond the end input=" + text
                    + " lower=" + lower + " upper=" + upper
                    + " lhs=" + result + " rhs=" + text);
        }

        int start = data.consumeInt(0, length - 1);
        int reported;
        int relative;
        try {
            reported = StringUtils.indexOf(text, " ", start);
            relative = StringUtils.indexOf(StringUtils.substring(text, start), " ");
        } catch (RuntimeException t) {
            return;
        }

        // indexOf's start offset and substring's start offset describe the
        // same suffix. A space found in that suffix has the same position
        // after translating its relative index back to the original string.
        int independent = relative < 0 ? -1 : start + relative;
        if (reported != independent) {
            throw new RuntimeException("[oracle:index-offset] metamorphic violation: "
                    + "suffix search disagrees with offset search input=" + text
                    + " start=" + start + " lhs=" + reported
                    + " rhs=" + independent);
        }
    }
}
```

</details>

---
## [5] ⚙️ harness-attempt · `attempt_001`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10

---
## [6] 🧠 LLM call — **harness generation** — model `gpt-6-sol`
<details><summary>▸ Prompt (2 message(s), ~31,292 chars, 1 new)</summary>

- *[system] message: identical to step [4] — not reprinted*
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.lang` (`package org.apache.commons.lang;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Lang_45_buggy`. A patch for the bug shown below is under analysis, but its diff is deliberately NOT shown to you. The functions listed are the ones the bug's failing test implicates (where it throws, or what it calls). Wherever these instructions say "the patched method(s)", "the patched code" or "the patched line", read: these target functions and the fault the failing test exposes in them. Your harness must call those functions so that behaviour is reachable from the fuzz entrypoint.

Patch under analysis: (diff withheld — work from the failing test and the target functions below)

Function `abbreviate`:
<signature>
public static String abbreviate(String str, int lower, int upper, String appendToEnd)
</signature>
<code>
    public static String abbreviate(String str, int lower, int upper, String appendToEnd) {
        // initial parameter checks
        if (str == null) {
            return null;
        }
        if (str.length() == 0) {
            return StringUtils.EMPTY;
        }

        // if the lower value is greater than the length of the string,
        // set to the length of the string
        // if the upper value is -1 (i.e. no limit) or is greater
        // than the length of the string, set to the length of the string
        if (upper == -1 || upper > str.length()) {
            upper = str.length();
        }
        // if upper is less than lower, raise it to lower
        if (upper < lower) {
            upper = lower;
        }

        StringBuffer result = new StringBuffer();
        int index = StringUtils.indexOf(str, " ", lower);
        if (index == -1) {
            result.append(str.substring(0, upper));
            // only if abbreviation has occured do we append the appendToEnd value
            if (upper != str.length()) {
                result.append(StringUtils.defaultString(appendToEnd));
            }
        } else if (index > upper) {
            result.append(str.substring(0, upper));
            result.append(StringUtils.defaultString(appendToEnd));
        } else {
            result.append(str.substring(0, index));
            result.append(StringUtils.defaultString(appendToEnd));
        }
        return result.toString();
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));

        // test lower value + append
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234-", WordUtils.abbreviate("01234 56789", 5, 10, "-"));
        assertEquals("01 23 45 67abc", WordUtils.abbreviate("01 23 45 67 89", 9, -1, "abc"));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, ""));

        // others
        assertEquals("", WordUtils.abbreviate("0123456790", 0,0,""));
        assertEquals("", WordUtils.abbreviate(" 0123456790", 0,-1,""));
    }
</xref>
Methods called by `abbreviate` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="length" from="StringUtils.java">
<signature>
public static int length(String str)
</signature>
<code>
    public static int length(String str) {
        return str == null ? 0 : str.length();
    }
</code>
</callee>
<callee name="indexOf" from="ArrayUtils.java">
<signature>
public static int indexOf(Object[] array, Object objectToFind)
</signature>
<code>
    public static int indexOf(Object[] array, Object objectToFind) {
        return indexOf(array, objectToFind, 0);
    }
</code>
<implementation in="ArrayUtils.java">
    public static int indexOf(Object[] array, Object objectToFind) {
        return indexOf(array, objectToFind, 0);
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(Object[] array, Object objectToFind, int startIndex) {
        if (array == null) {
            return INDEX_NOT_FOUND;
        }
        if (startIndex < 0) {
            startIndex = 0;
        }
        if (objectToFind == null) {
            for (int i = startIndex; i < array.length; i++) {
                if (array[i] == null) {
                    return i;
                }
            }
        } else {
            for (int i = startIndex; i < array.length; i++) {
                if (objectToFind.equals(array[i])) {
                    return i;
                }
            }
        }
        return INDEX_NOT_FOUND;
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(long[] array, long valueToFind) {
        return indexOf(array, valueToFind, 0);
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(long[] array, long valueToFind, int startIndex) {
        if (array == null) {
            return INDEX_NOT_FOUND;
        }
        if (startIndex < 0) {
            startIndex = 0;
        }
        for (int i = startIndex; i < array.length; i++) {
            if (valueToFind == array[i]) {
                return i;
            }
        }
        return INDEX_NOT_FOUND;
    }
</implementation>
</callee>
<callee name="substring" from="StringUtils.java">
<signature>
public static String substring(String str, int start)
</signature>
<code>
    public static String substring(String str, int start) {
        if (str == null) {
            return null;
        }

        // handle negatives, which means last n characters
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        if (start < 0) {
            start = 0;
        }
        if (start > str.length()) {
            return EMPTY;
        }

        return str.substring(start);
    }
</code>
<implementation in="StringUtils.java">
    public static String substring(String str, int start) {
        if (str == null) {
            return null;
        }

        // handle negatives, which means last n characters
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        if (start < 0) {
            start = 0;
        }
        if (start > str.length()) {
            return EMPTY;
        }

        return str.substring(start);
    }
</implementation>
<implementation in="StringUtils.java">
    public static String substring(String str, int start, int end) {
        if (str == null) {
            return null;
        }

        // handle negatives
        if (end < 0) {
            end = str.length() + end; // remember end is negative
        }
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        // check length next
        if (end > str.length()) {
            end = str.length();
        }

        // if start is greater than end, return ""
        if (start > end) {
            return EMPTY;
        }

        if (start < 0) {
            start = 0;
        }
        if (end < 0) {
            end = 0;
        }

        return str.substring(start, end);
    }
</implementation>
</callee>
<callee name="defaultString" from="StringUtils.java">
<signature>
public static String defaultString(String str)
</signature>
<code>
    public static String defaultString(String str) {
        return str == null ? EMPTY : str;
    }
</code>
<implementation in="StringUtils.java">
    public static String defaultString(String str) {
        return str == null ? EMPTY : str;
    }
</implementation>
<implementation in="StringUtils.java">
    public static String defaultString(String str, String defaultStr) {
        return str == null ? defaultStr : str;
    }
</implementation>
</callee>
<callee name="toString" from="ArrayUtils.java">
<signature>
public static String toString(Object array)
</signature>
<code>
    public static String toString(Object array) {
        return toString(array, "{}");
    }
</code>
<implementation in="ArrayUtils.java">
    public static String toString(Object array) {
        return toString(array, "{}");
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static String toString(Object array, String stringIfNull) {
        if (array == null) {
            return stringIfNull;
        }
        return new ToStringBuilder(array, ToStringStyle.SIMPLE_STYLE).append(array).toString();
    }
</implementation>
<implementation in="BooleanUtils.java">
    public static String toString(Boolean bool, String trueString, String falseString, String nullString) {
        if (bool == null) {
            return nullString;
        }
        return bool.booleanValue() ? trueString : falseString;
    }
</implementation>
<implementation in="BooleanUtils.java">
    public static String toString(boolean bool, String trueString, String falseString) {
        return bool ? trueString : falseString;
    }
</implementation>
</callee>

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `WordUtils`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: java.lang.StringIndexOutOfBoundsException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `abbreviate` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself: for each constraint the documentation or the shown code places on an argument or on the receiver, establish it in the harness BEFORE the call rather than hoping the fuzzer satisfies it. For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: java.lang.StringIndexOutOfBoundsException
message: begin 0, end 15, length 10
thrown_at: org.apache.commons.lang.WordUtils.abbreviate(WordUtils.java:629)
</ground_truth_crash>
Trigger lines: numeric argument exceeds the string length in the same call. Mirror these calls and use FuzzedDataProvider to vary the numeric arguments at or beyond the string length:
<key_calls class="org.apache.commons.lang.WordUtilsTest" method="testAbbreviate">
assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));
</key_calls>
<failing_test class="org.apache.commons.lang.WordUtilsTest" method="testAbbreviate">
    public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("01
        // ... (truncated)
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.lang.WordUtilsTest::testAbbreviate
java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.

SAME-NAME OVERLOADS (documented to agree where their docs match — a sibling-agreement check compares them on equivalent inputs):
  capitalize(String str) / (String str, char[] delimiters)
  capitalizeFully(String str) / (String str, char[] delimiters)
  initials(String str) / (String str, char[] delimiters)
  uncapitalize(String str) / (String str, char[] delimiters)
  wrap(String str, int wrapLength) / (String str, int wrapLength, String newLineStr, boolean wrapLongWords)
  wrapText(String str, int lineLength) / (String str, String newLineChars, int lineLength)

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- StringUtils.indexOf
- StringUtils.defaultString
</root_cause_reachable>
Already covered by earlier harnesses — target something different:
Functions covered:
- org.apache.commons.lang.FuzzHarness.fuzzerTestOneInput
- org.apache.commons.lang.WordUtils.abbreviate
Crashes already found:
- java.lang.StringIndexOutOfBoundsException@org.apache.commons.lang.WordUtils.abbreviate
If the crash you plan to reproduce has the SAME signature as one already listed above, this harness must instead win through a post-condition / metamorphic assertion (see the MANDATORY check below) — re-triggering an already-found signature adds no new evidence, and a campaign of identical crash reproducers is blind to patches that merely delete the throw.
Uncovered functions to steer toward:
- StringUtils.indexOf
- StringUtils.defaultString
Check FAMILIES already covered by accepted harnesses: {anchor, bounds, index-offset}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): java.lang.StringIndexOutOfBoundsException@org.apache.commons.lang.WordUtils.abbreviate. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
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
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~3,107 chars)</summary>

```
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // Anchor: this is the exact call from WordUtilsTest.testAbbreviate.
        try {
            WordUtils.abbreviate("0123456789", 15, 20, null);
        } catch (RuntimeException t) {
            if (t instanceof StringIndexOutOfBoundsException) {
                for (StackTraceElement frame : t.getStackTrace()) {
                    if ("org.apache.commons.lang.WordUtils".equals(frame.getClassName())
                            && "abbreviate".equals(frame.getMethodName())) {
                        throw t;
                    }
                }
            }
            return;
        }

        String str = "q" + data.consumeAsciiString(80).replace(' ', 'q');
        int lower = str.length() + data.consumeInt(1, 30);
        int upper = lower + data.consumeInt(0, 30);
        String suffix = data.consumeAsciiString(12);

        try {
            String result = WordUtils.abbreviate(str, lower, upper, suffix);
            String baseline = WordUtils.abbreviate(str, 0, -1, suffix);

            // With no spaces and an upper bound beyond the string length, the
            // shown contract returns the whole string without an appended suffix.
            // A patch that only suppresses the substring failure could return
            // a truncated string or append a suffix incorrectly.
            if (!str.equals(result) || !result.equals(baseline)) {
                throw new RuntimeException(
                        "[oracle:whole-word] metamorphic violation: no-space abbreviation "
                                + "input=" + str + " lower=" + lower + " upper=" + upper
                                + " suffix=" + suffix + " lhs=" + result
                                + " rhs=" + baseline);
            }

            String spaced = str + " " + "tail";
            int space = str.length();
            String withNull = WordUtils.abbreviate(spaced, space, spaced.length(), null);
            String withEmpty = WordUtils.abbreviate(spaced, space, spaced.length(), "");

            // StringUtils.defaultString(null) is EMPTY, so null and empty
            // appendToEnd values must produce identical abbreviations. This
            // also exercises the reachable defaultString path independently
            // of the out-of-bounds symptom.
            if (!withNull.equals(withEmpty)) {
                throw new RuntimeException(
                        "[oracle:default-suffix] metamorphic violation: null versus empty suffix "
                                + "input=" + spaced + " lhs=" + withNull
                                + " rhs=" + withEmpty);
            }
        } catch (RuntimeException t) {
            if (t.getMessage() != null && t.getMessage().startsWith("[oracle:")) {
                throw t;
            }
            // A rejected exploratory input does not establish a wrong result.
        }
    }
}
```

</details>

---
## [7] ⚙️ harness-attempt · `attempt_002`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10

---
## [8] 🧠 LLM call — **harness generation** — model `gpt-6-sol`
<details><summary>▸ Prompt (2 message(s), ~31,320 chars, 1 new)</summary>

- *[system] message: identical to step [4] — not reprinted*
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.lang` (`package org.apache.commons.lang;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Lang_45_buggy`. A patch for the bug shown below is under analysis, but its diff is deliberately NOT shown to you. The functions listed are the ones the bug's failing test implicates (where it throws, or what it calls). Wherever these instructions say "the patched method(s)", "the patched code" or "the patched line", read: these target functions and the fault the failing test exposes in them. Your harness must call those functions so that behaviour is reachable from the fuzz entrypoint.

Patch under analysis: (diff withheld — work from the failing test and the target functions below)

Function `abbreviate`:
<signature>
public static String abbreviate(String str, int lower, int upper, String appendToEnd)
</signature>
<code>
    public static String abbreviate(String str, int lower, int upper, String appendToEnd) {
        // initial parameter checks
        if (str == null) {
            return null;
        }
        if (str.length() == 0) {
            return StringUtils.EMPTY;
        }

        // if the lower value is greater than the length of the string,
        // set to the length of the string
        // if the upper value is -1 (i.e. no limit) or is greater
        // than the length of the string, set to the length of the string
        if (upper == -1 || upper > str.length()) {
            upper = str.length();
        }
        // if upper is less than lower, raise it to lower
        if (upper < lower) {
            upper = lower;
        }

        StringBuffer result = new StringBuffer();
        int index = StringUtils.indexOf(str, " ", lower);
        if (index == -1) {
            result.append(str.substring(0, upper));
            // only if abbreviation has occured do we append the appendToEnd value
            if (upper != str.length()) {
                result.append(StringUtils.defaultString(appendToEnd));
            }
        } else if (index > upper) {
            result.append(str.substring(0, upper));
            result.append(StringUtils.defaultString(appendToEnd));
        } else {
            result.append(str.substring(0, index));
            result.append(StringUtils.defaultString(appendToEnd));
        }
        return result.toString();
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));

        // test lower value + append
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234-", WordUtils.abbreviate("01234 56789", 5, 10, "-"));
        assertEquals("01 23 45 67abc", WordUtils.abbreviate("01 23 45 67 89", 9, -1, "abc"));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, ""));

        // others
        assertEquals("", WordUtils.abbreviate("0123456790", 0,0,""));
        assertEquals("", WordUtils.abbreviate(" 0123456790", 0,-1,""));
    }
</xref>
Methods called by `abbreviate` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="length" from="StringUtils.java">
<signature>
public static int length(String str)
</signature>
<code>
    public static int length(String str) {
        return str == null ? 0 : str.length();
    }
</code>
</callee>
<callee name="indexOf" from="ArrayUtils.java">
<signature>
public static int indexOf(Object[] array, Object objectToFind)
</signature>
<code>
    public static int indexOf(Object[] array, Object objectToFind) {
        return indexOf(array, objectToFind, 0);
    }
</code>
<implementation in="ArrayUtils.java">
    public static int indexOf(Object[] array, Object objectToFind) {
        return indexOf(array, objectToFind, 0);
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(Object[] array, Object objectToFind, int startIndex) {
        if (array == null) {
            return INDEX_NOT_FOUND;
        }
        if (startIndex < 0) {
            startIndex = 0;
        }
        if (objectToFind == null) {
            for (int i = startIndex; i < array.length; i++) {
                if (array[i] == null) {
                    return i;
                }
            }
        } else {
            for (int i = startIndex; i < array.length; i++) {
                if (objectToFind.equals(array[i])) {
                    return i;
                }
            }
        }
        return INDEX_NOT_FOUND;
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(long[] array, long valueToFind) {
        return indexOf(array, valueToFind, 0);
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(long[] array, long valueToFind, int startIndex) {
        if (array == null) {
            return INDEX_NOT_FOUND;
        }
        if (startIndex < 0) {
            startIndex = 0;
        }
        for (int i = startIndex; i < array.length; i++) {
            if (valueToFind == array[i]) {
                return i;
            }
        }
        return INDEX_NOT_FOUND;
    }
</implementation>
</callee>
<callee name="substring" from="StringUtils.java">
<signature>
public static String substring(String str, int start)
</signature>
<code>
    public static String substring(String str, int start) {
        if (str == null) {
            return null;
        }

        // handle negatives, which means last n characters
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        if (start < 0) {
            start = 0;
        }
        if (start > str.length()) {
            return EMPTY;
        }

        return str.substring(start);
    }
</code>
<implementation in="StringUtils.java">
    public static String substring(String str, int start) {
        if (str == null) {
            return null;
        }

        // handle negatives, which means last n characters
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        if (start < 0) {
            start = 0;
        }
        if (start > str.length()) {
            return EMPTY;
        }

        return str.substring(start);
    }
</implementation>
<implementation in="StringUtils.java">
    public static String substring(String str, int start, int end) {
        if (str == null) {
            return null;
        }

        // handle negatives
        if (end < 0) {
            end = str.length() + end; // remember end is negative
        }
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        // check length next
        if (end > str.length()) {
            end = str.length();
        }

        // if start is greater than end, return ""
        if (start > end) {
            return EMPTY;
        }

        if (start < 0) {
            start = 0;
        }
        if (end < 0) {
            end = 0;
        }

        return str.substring(start, end);
    }
</implementation>
</callee>
<callee name="defaultString" from="StringUtils.java">
<signature>
public static String defaultString(String str)
</signature>
<code>
    public static String defaultString(String str) {
        return str == null ? EMPTY : str;
    }
</code>
<implementation in="StringUtils.java">
    public static String defaultString(String str) {
        return str == null ? EMPTY : str;
    }
</implementation>
<implementation in="StringUtils.java">
    public static String defaultString(String str, String defaultStr) {
        return str == null ? defaultStr : str;
    }
</implementation>
</callee>
<callee name="toString" from="ArrayUtils.java">
<signature>
public static String toString(Object array)
</signature>
<code>
    public static String toString(Object array) {
        return toString(array, "{}");
    }
</code>
<implementation in="ArrayUtils.java">
    public static String toString(Object array) {
        return toString(array, "{}");
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static String toString(Object array, String stringIfNull) {
        if (array == null) {
            return stringIfNull;
        }
        return new ToStringBuilder(array, ToStringStyle.SIMPLE_STYLE).append(array).toString();
    }
</implementation>
<implementation in="BooleanUtils.java">
    public static String toString(Boolean bool, String trueString, String falseString, String nullString) {
        if (bool == null) {
            return nullString;
        }
        return bool.booleanValue() ? trueString : falseString;
    }
</implementation>
<implementation in="BooleanUtils.java">
    public static String toString(boolean bool, String trueString, String falseString) {
        return bool ? trueString : falseString;
    }
</implementation>
</callee>

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `WordUtils`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: java.lang.StringIndexOutOfBoundsException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `abbreviate` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself: for each constraint the documentation or the shown code places on an argument or on the receiver, establish it in the harness BEFORE the call rather than hoping the fuzzer satisfies it. For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: java.lang.StringIndexOutOfBoundsException
message: begin 0, end 15, length 10
thrown_at: org.apache.commons.lang.WordUtils.abbreviate(WordUtils.java:629)
</ground_truth_crash>
Trigger lines: numeric argument exceeds the string length in the same call. Mirror these calls and use FuzzedDataProvider to vary the numeric arguments at or beyond the string length:
<key_calls class="org.apache.commons.lang.WordUtilsTest" method="testAbbreviate">
assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));
</key_calls>
<failing_test class="org.apache.commons.lang.WordUtilsTest" method="testAbbreviate">
    public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("01
        // ... (truncated)
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.lang.WordUtilsTest::testAbbreviate
java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.

SAME-NAME OVERLOADS (documented to agree where their docs match — a sibling-agreement check compares them on equivalent inputs):
  capitalize(String str) / (String str, char[] delimiters)
  capitalizeFully(String str) / (String str, char[] delimiters)
  initials(String str) / (String str, char[] delimiters)
  uncapitalize(String str) / (String str, char[] delimiters)
  wrap(String str, int wrapLength) / (String str, int wrapLength, String newLineStr, boolean wrapLongWords)
  wrapText(String str, int lineLength) / (String str, String newLineChars, int lineLength)

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- StringUtils.indexOf
- StringUtils.defaultString
</root_cause_reachable>
Already covered by earlier harnesses — target something different:
Functions covered:
- org.apache.commons.lang.FuzzHarness.fuzzerTestOneInput
- org.apache.commons.lang.WordUtils.abbreviate
Crashes already found:
- java.lang.StringIndexOutOfBoundsException@org.apache.commons.lang.WordUtils.abbreviate
If the crash you plan to reproduce has the SAME signature as one already listed above, this harness must instead win through a post-condition / metamorphic assertion (see the MANDATORY check below) — re-triggering an already-found signature adds no new evidence, and a campaign of identical crash reproducers is blind to patches that merely delete the throw.
Uncovered functions to steer toward:
- StringUtils.indexOf
- StringUtils.defaultString
Check FAMILIES already covered by accepted harnesses: {anchor, bounds, default-suffix, index-offset, whole-word}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): java.lang.StringIndexOutOfBoundsException@org.apache.commons.lang.WordUtils.abbreviate. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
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
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~3,606 chars)</summary>

```
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // Anchor: this is the exact call from the failing test.
        String anchor;
        try {
            anchor = WordUtils.abbreviate("0123456789", 15, 20, null);
        } catch (RuntimeException t) {
            if (isRootCause(t)) {
                throw t;
            }
            return;
        }

        // The test's contract requires the entire string when lower exceeds
        // its length. Merely deleting the failing substring operation would
        // not necessarily preserve that result.
        if (!"0123456789".equals(anchor)) {
            throw new RuntimeException(
                    "[oracle:anchor-result] metamorphic violation: expected full input"
                            + " input=0123456789 lhs=" + anchor + " rhs=0123456789");
        }

        String str = "x" + data.consumeAsciiString(64) + "y";
        int lower = str.length() + data.consumeInt(1, 12);
        int upper = lower + data.consumeInt(0, 12);

        String result;
        try {
            result = WordUtils.abbreviate(str, lower, upper, null);
        } catch (RuntimeException t) {
            if (isRootCause(t)) {
                throw t;
            }
            return;
        }

        // As in the anchor test, an abbreviation starting beyond the input
        // leaves the whole non-empty input intact, irrespective of its content.
        if (!str.equals(result)) {
            throw new RuntimeException(
                    "[oracle:past-end-result] metamorphic violation: expected full input"
                            + " input=" + str + " lower=" + lower + " upper=" + upper
                            + " lhs=" + result + " rhs=" + str);
        }

        String searchable = "a" + data.consumeAsciiString(32) + " b";
        int start = data.consumeInt(0, searchable.length());

        int asString;
        int asCharacter;
        try {
            asString = StringUtils.indexOf(searchable, " ", start);
            asCharacter = StringUtils.indexOf(searchable, ' ', start);
        } catch (RuntimeException t) {
            return;
        }

        // Both real StringUtils overloads search for the same single space
        // from the same offset; their reported positions must agree even
        // when the caller's later abbreviation would mask a search error.
        if (asString != asCharacter) {
            throw new RuntimeException(
                    "[oracle:search-overloads] metamorphic violation: string and char search"
                            + " input=" + searchable + " start=" + start
                            + " lhs=" + asString + " rhs=" + asCharacter);
        }
    }

    private static boolean isRootCause(RuntimeException t) {
        if (!(t instanceof StringIndexOutOfBoundsException)) {
            return false;
        }
        for (StackTraceElement frame : t.getStackTrace()) {
            if ("org.apache.commons.lang.WordUtils".equals(frame.getClassName())
                    && "abbreviate".equals(frame.getMethodName())) {
                return true;
            }
            if ("org.apache.commons.lang.StringUtils".equals(frame.getClassName())
                    && ("indexOf".equals(frame.getMethodName())
                            || "defaultString".equals(frame.getMethodName()))) {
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
- trigger: java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10

---
## [10] 🧠 LLM call — **harness generation** — model `gpt-6-sol`
<details><summary>▸ Prompt (2 message(s), ~31,370 chars, 1 new)</summary>

- *[system] message: identical to step [4] — not reprinted*
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.lang` (`package org.apache.commons.lang;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Lang_45_buggy`. A patch for the bug shown below is under analysis, but its diff is deliberately NOT shown to you. The functions listed are the ones the bug's failing test implicates (where it throws, or what it calls). Wherever these instructions say "the patched method(s)", "the patched code" or "the patched line", read: these target functions and the fault the failing test exposes in them. Your harness must call those functions so that behaviour is reachable from the fuzz entrypoint.

Patch under analysis: (diff withheld — work from the failing test and the target functions below)

Function `abbreviate`:
<signature>
public static String abbreviate(String str, int lower, int upper, String appendToEnd)
</signature>
<code>
    public static String abbreviate(String str, int lower, int upper, String appendToEnd) {
        // initial parameter checks
        if (str == null) {
            return null;
        }
        if (str.length() == 0) {
            return StringUtils.EMPTY;
        }

        // if the lower value is greater than the length of the string,
        // set to the length of the string
        // if the upper value is -1 (i.e. no limit) or is greater
        // than the length of the string, set to the length of the string
        if (upper == -1 || upper > str.length()) {
            upper = str.length();
        }
        // if upper is less than lower, raise it to lower
        if (upper < lower) {
            upper = lower;
        }

        StringBuffer result = new StringBuffer();
        int index = StringUtils.indexOf(str, " ", lower);
        if (index == -1) {
            result.append(str.substring(0, upper));
            // only if abbreviation has occured do we append the appendToEnd value
            if (upper != str.length()) {
                result.append(StringUtils.defaultString(appendToEnd));
            }
        } else if (index > upper) {
            result.append(str.substring(0, upper));
            result.append(StringUtils.defaultString(appendToEnd));
        } else {
            result.append(str.substring(0, index));
            result.append(StringUtils.defaultString(appendToEnd));
        }
        return result.toString();
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));

        // test lower value + append
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234-", WordUtils.abbreviate("01234 56789", 5, 10, "-"));
        assertEquals("01 23 45 67abc", WordUtils.abbreviate("01 23 45 67 89", 9, -1, "abc"));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, ""));

        // others
        assertEquals("", WordUtils.abbreviate("0123456790", 0,0,""));
        assertEquals("", WordUtils.abbreviate(" 0123456790", 0,-1,""));
    }
</xref>
Methods called by `abbreviate` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="length" from="StringUtils.java">
<signature>
public static int length(String str)
</signature>
<code>
    public static int length(String str) {
        return str == null ? 0 : str.length();
    }
</code>
</callee>
<callee name="indexOf" from="ArrayUtils.java">
<signature>
public static int indexOf(Object[] array, Object objectToFind)
</signature>
<code>
    public static int indexOf(Object[] array, Object objectToFind) {
        return indexOf(array, objectToFind, 0);
    }
</code>
<implementation in="ArrayUtils.java">
    public static int indexOf(Object[] array, Object objectToFind) {
        return indexOf(array, objectToFind, 0);
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(Object[] array, Object objectToFind, int startIndex) {
        if (array == null) {
            return INDEX_NOT_FOUND;
        }
        if (startIndex < 0) {
            startIndex = 0;
        }
        if (objectToFind == null) {
            for (int i = startIndex; i < array.length; i++) {
                if (array[i] == null) {
                    return i;
                }
            }
        } else {
            for (int i = startIndex; i < array.length; i++) {
                if (objectToFind.equals(array[i])) {
                    return i;
                }
            }
        }
        return INDEX_NOT_FOUND;
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(long[] array, long valueToFind) {
        return indexOf(array, valueToFind, 0);
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(long[] array, long valueToFind, int startIndex) {
        if (array == null) {
            return INDEX_NOT_FOUND;
        }
        if (startIndex < 0) {
            startIndex = 0;
        }
        for (int i = startIndex; i < array.length; i++) {
            if (valueToFind == array[i]) {
                return i;
            }
        }
        return INDEX_NOT_FOUND;
    }
</implementation>
</callee>
<callee name="substring" from="StringUtils.java">
<signature>
public static String substring(String str, int start)
</signature>
<code>
    public static String substring(String str, int start) {
        if (str == null) {
            return null;
        }

        // handle negatives, which means last n characters
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        if (start < 0) {
            start = 0;
        }
        if (start > str.length()) {
            return EMPTY;
        }

        return str.substring(start);
    }
</code>
<implementation in="StringUtils.java">
    public static String substring(String str, int start) {
        if (str == null) {
            return null;
        }

        // handle negatives, which means last n characters
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        if (start < 0) {
            start = 0;
        }
        if (start > str.length()) {
            return EMPTY;
        }

        return str.substring(start);
    }
</implementation>
<implementation in="StringUtils.java">
    public static String substring(String str, int start, int end) {
        if (str == null) {
            return null;
        }

        // handle negatives
        if (end < 0) {
            end = str.length() + end; // remember end is negative
        }
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        // check length next
        if (end > str.length()) {
            end = str.length();
        }

        // if start is greater than end, return ""
        if (start > end) {
            return EMPTY;
        }

        if (start < 0) {
            start = 0;
        }
        if (end < 0) {
            end = 0;
        }

        return str.substring(start, end);
    }
</implementation>
</callee>
<callee name="defaultString" from="StringUtils.java">
<signature>
public static String defaultString(String str)
</signature>
<code>
    public static String defaultString(String str) {
        return str == null ? EMPTY : str;
    }
</code>
<implementation in="StringUtils.java">
    public static String defaultString(String str) {
        return str == null ? EMPTY : str;
    }
</implementation>
<implementation in="StringUtils.java">
    public static String defaultString(String str, String defaultStr) {
        return str == null ? defaultStr : str;
    }
</implementation>
</callee>
<callee name="toString" from="ArrayUtils.java">
<signature>
public static String toString(Object array)
</signature>
<code>
    public static String toString(Object array) {
        return toString(array, "{}");
    }
</code>
<implementation in="ArrayUtils.java">
    public static String toString(Object array) {
        return toString(array, "{}");
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static String toString(Object array, String stringIfNull) {
        if (array == null) {
            return stringIfNull;
        }
        return new ToStringBuilder(array, ToStringStyle.SIMPLE_STYLE).append(array).toString();
    }
</implementation>
<implementation in="BooleanUtils.java">
    public static String toString(Boolean bool, String trueString, String falseString, String nullString) {
        if (bool == null) {
            return nullString;
        }
        return bool.booleanValue() ? trueString : falseString;
    }
</implementation>
<implementation in="BooleanUtils.java">
    public static String toString(boolean bool, String trueString, String falseString) {
        return bool ? trueString : falseString;
    }
</implementation>
</callee>

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `WordUtils`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: java.lang.StringIndexOutOfBoundsException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `abbreviate` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself: for each constraint the documentation or the shown code places on an argument or on the receiver, establish it in the harness BEFORE the call rather than hoping the fuzzer satisfies it. For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: java.lang.StringIndexOutOfBoundsException
message: begin 0, end 15, length 10
thrown_at: org.apache.commons.lang.WordUtils.abbreviate(WordUtils.java:629)
</ground_truth_crash>
Trigger lines: numeric argument exceeds the string length in the same call. Mirror these calls and use FuzzedDataProvider to vary the numeric arguments at or beyond the string length:
<key_calls class="org.apache.commons.lang.WordUtilsTest" method="testAbbreviate">
assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));
</key_calls>
<failing_test class="org.apache.commons.lang.WordUtilsTest" method="testAbbreviate">
    public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("01
        // ... (truncated)
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.lang.WordUtilsTest::testAbbreviate
java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.

SAME-NAME OVERLOADS (documented to agree where their docs match — a sibling-agreement check compares them on equivalent inputs):
  capitalize(String str) / (String str, char[] delimiters)
  capitalizeFully(String str) / (String str, char[] delimiters)
  initials(String str) / (String str, char[] delimiters)
  uncapitalize(String str) / (String str, char[] delimiters)
  wrap(String str, int wrapLength) / (String str, int wrapLength, String newLineStr, boolean wrapLongWords)
  wrapText(String str, int lineLength) / (String str, String newLineChars, int lineLength)

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- StringUtils.indexOf
- StringUtils.defaultString
</root_cause_reachable>
Already covered by earlier harnesses — target something different:
Functions covered:
- org.apache.commons.lang.FuzzHarness.fuzzerTestOneInput
- org.apache.commons.lang.WordUtils.abbreviate
Crashes already found:
- java.lang.StringIndexOutOfBoundsException@org.apache.commons.lang.WordUtils.abbreviate
If the crash you plan to reproduce has the SAME signature as one already listed above, this harness must instead win through a post-condition / metamorphic assertion (see the MANDATORY check below) — re-triggering an already-found signature adds no new evidence, and a campaign of identical crash reproducers is blind to patches that merely delete the throw.
Uncovered functions to steer toward:
- StringUtils.indexOf
- StringUtils.defaultString
Check FAMILIES already covered by accepted harnesses: {anchor, anchor-result, bounds, default-suffix, index-offset, past-end-result, search-overloads, whole-word}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): java.lang.StringIndexOutOfBoundsException@org.apache.commons.lang.WordUtils.abbreviate. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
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
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~2,419 chars)</summary>

```
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        try {
            WordUtils.abbreviate("0123456789", 15, 20, null);
        } catch (RuntimeException t) {
            if (isRootCause(t)) {
                throw t;
            }
        }

        String prefix = "a" + data.consumeAsciiString(24).replace(' ', 'x');
        String suffix = "b" + data.consumeAsciiString(24).replace(' ', 'y');
        String str = prefix + "\t" + suffix;
        int upper = data.consumeInt(1, prefix.length());
        int lower = str.length() + data.consumeInt(1, 32);

        try {
            WordUtils.abbreviate(str, lower, lower + data.consumeInt(0, 32), null);
        } catch (RuntimeException t) {
            if (isRootCause(t)) {
                throw t;
            }
        }

        try {
            String actual = WordUtils.abbreviate(str, 0, upper, "");
            String expected = StringUtils.substring(str, 0, upper);
            // The shown contract searches for a literal space, not a tab. With
            // no spaces in str, abbreviation at an in-bounds upper limit must
            // retain exactly that prefix; merely suppressing a throw cannot
            // substitute for producing the required abbreviated text.
            if (!expected.equals(actual)) {
                throw new RuntimeException(
                        "[oracle:tab-delimiter] metamorphic violation: tab is not a space"
                                + " input=" + str + " upper=" + upper
                                + " lhs=" + actual + " rhs=" + expected);
            }
        } catch (RuntimeException t) {
            if (t.getMessage() != null
                    && t.getMessage().startsWith("[oracle:tab-delimiter]")) {
                throw t;
            }
        }
    }

    private static boolean isRootCause(RuntimeException t) {
        if (!(t instanceof StringIndexOutOfBoundsException)) {
            return false;
        }
        for (StackTraceElement frame : t.getStackTrace()) {
            if (frame.getClassName().equals("org.apache.commons.lang.WordUtils")
                    && frame.getMethodName().equals("abbreviate")) {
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
- trigger: java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10

---
## [12] 🧠 LLM call — **harness generation** — model `gpt-6-sol`
<details><summary>▸ Prompt (2 message(s), ~31,385 chars, 1 new)</summary>

- *[system] message: identical to step [4] — not reprinted*
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.lang` (`package org.apache.commons.lang;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Lang_45_buggy`. A patch for the bug shown below is under analysis, but its diff is deliberately NOT shown to you. The functions listed are the ones the bug's failing test implicates (where it throws, or what it calls). Wherever these instructions say "the patched method(s)", "the patched code" or "the patched line", read: these target functions and the fault the failing test exposes in them. Your harness must call those functions so that behaviour is reachable from the fuzz entrypoint.

Patch under analysis: (diff withheld — work from the failing test and the target functions below)

Function `abbreviate`:
<signature>
public static String abbreviate(String str, int lower, int upper, String appendToEnd)
</signature>
<code>
    public static String abbreviate(String str, int lower, int upper, String appendToEnd) {
        // initial parameter checks
        if (str == null) {
            return null;
        }
        if (str.length() == 0) {
            return StringUtils.EMPTY;
        }

        // if the lower value is greater than the length of the string,
        // set to the length of the string
        // if the upper value is -1 (i.e. no limit) or is greater
        // than the length of the string, set to the length of the string
        if (upper == -1 || upper > str.length()) {
            upper = str.length();
        }
        // if upper is less than lower, raise it to lower
        if (upper < lower) {
            upper = lower;
        }

        StringBuffer result = new StringBuffer();
        int index = StringUtils.indexOf(str, " ", lower);
        if (index == -1) {
            result.append(str.substring(0, upper));
            // only if abbreviation has occured do we append the appendToEnd value
            if (upper != str.length()) {
                result.append(StringUtils.defaultString(appendToEnd));
            }
        } else if (index > upper) {
            result.append(str.substring(0, upper));
            result.append(StringUtils.defaultString(appendToEnd));
        } else {
            result.append(str.substring(0, index));
            result.append(StringUtils.defaultString(appendToEnd));
        }
        return result.toString();
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));

        // test lower value + append
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234-", WordUtils.abbreviate("01234 56789", 5, 10, "-"));
        assertEquals("01 23 45 67abc", WordUtils.abbreviate("01 23 45 67 89", 9, -1, "abc"));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, ""));

        // others
        assertEquals("", WordUtils.abbreviate("0123456790", 0,0,""));
        assertEquals("", WordUtils.abbreviate(" 0123456790", 0,-1,""));
    }
</xref>
Methods called by `abbreviate` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="length" from="StringUtils.java">
<signature>
public static int length(String str)
</signature>
<code>
    public static int length(String str) {
        return str == null ? 0 : str.length();
    }
</code>
</callee>
<callee name="indexOf" from="ArrayUtils.java">
<signature>
public static int indexOf(Object[] array, Object objectToFind)
</signature>
<code>
    public static int indexOf(Object[] array, Object objectToFind) {
        return indexOf(array, objectToFind, 0);
    }
</code>
<implementation in="ArrayUtils.java">
    public static int indexOf(Object[] array, Object objectToFind) {
        return indexOf(array, objectToFind, 0);
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(Object[] array, Object objectToFind, int startIndex) {
        if (array == null) {
            return INDEX_NOT_FOUND;
        }
        if (startIndex < 0) {
            startIndex = 0;
        }
        if (objectToFind == null) {
            for (int i = startIndex; i < array.length; i++) {
                if (array[i] == null) {
                    return i;
                }
            }
        } else {
            for (int i = startIndex; i < array.length; i++) {
                if (objectToFind.equals(array[i])) {
                    return i;
                }
            }
        }
        return INDEX_NOT_FOUND;
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(long[] array, long valueToFind) {
        return indexOf(array, valueToFind, 0);
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static int indexOf(long[] array, long valueToFind, int startIndex) {
        if (array == null) {
            return INDEX_NOT_FOUND;
        }
        if (startIndex < 0) {
            startIndex = 0;
        }
        for (int i = startIndex; i < array.length; i++) {
            if (valueToFind == array[i]) {
                return i;
            }
        }
        return INDEX_NOT_FOUND;
    }
</implementation>
</callee>
<callee name="substring" from="StringUtils.java">
<signature>
public static String substring(String str, int start)
</signature>
<code>
    public static String substring(String str, int start) {
        if (str == null) {
            return null;
        }

        // handle negatives, which means last n characters
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        if (start < 0) {
            start = 0;
        }
        if (start > str.length()) {
            return EMPTY;
        }

        return str.substring(start);
    }
</code>
<implementation in="StringUtils.java">
    public static String substring(String str, int start) {
        if (str == null) {
            return null;
        }

        // handle negatives, which means last n characters
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        if (start < 0) {
            start = 0;
        }
        if (start > str.length()) {
            return EMPTY;
        }

        return str.substring(start);
    }
</implementation>
<implementation in="StringUtils.java">
    public static String substring(String str, int start, int end) {
        if (str == null) {
            return null;
        }

        // handle negatives
        if (end < 0) {
            end = str.length() + end; // remember end is negative
        }
        if (start < 0) {
            start = str.length() + start; // remember start is negative
        }

        // check length next
        if (end > str.length()) {
            end = str.length();
        }

        // if start is greater than end, return ""
        if (start > end) {
            return EMPTY;
        }

        if (start < 0) {
            start = 0;
        }
        if (end < 0) {
            end = 0;
        }

        return str.substring(start, end);
    }
</implementation>
</callee>
<callee name="defaultString" from="StringUtils.java">
<signature>
public static String defaultString(String str)
</signature>
<code>
    public static String defaultString(String str) {
        return str == null ? EMPTY : str;
    }
</code>
<implementation in="StringUtils.java">
    public static String defaultString(String str) {
        return str == null ? EMPTY : str;
    }
</implementation>
<implementation in="StringUtils.java">
    public static String defaultString(String str, String defaultStr) {
        return str == null ? defaultStr : str;
    }
</implementation>
</callee>
<callee name="toString" from="ArrayUtils.java">
<signature>
public static String toString(Object array)
</signature>
<code>
    public static String toString(Object array) {
        return toString(array, "{}");
    }
</code>
<implementation in="ArrayUtils.java">
    public static String toString(Object array) {
        return toString(array, "{}");
    }
</implementation>
<implementation in="ArrayUtils.java">
    public static String toString(Object array, String stringIfNull) {
        if (array == null) {
            return stringIfNull;
        }
        return new ToStringBuilder(array, ToStringStyle.SIMPLE_STYLE).append(array).toString();
    }
</implementation>
<implementation in="BooleanUtils.java">
    public static String toString(Boolean bool, String trueString, String falseString, String nullString) {
        if (bool == null) {
            return nullString;
        }
        return bool.booleanValue() ? trueString : falseString;
    }
</implementation>
<implementation in="BooleanUtils.java">
    public static String toString(boolean bool, String trueString, String falseString) {
        return bool ? trueString : falseString;
    }
</implementation>
</callee>

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `WordUtils`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: java.lang.StringIndexOutOfBoundsException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `abbreviate` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself: for each constraint the documentation or the shown code places on an argument or on the receiver, establish it in the harness BEFORE the call rather than hoping the fuzzer satisfies it. For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: java.lang.StringIndexOutOfBoundsException
message: begin 0, end 15, length 10
thrown_at: org.apache.commons.lang.WordUtils.abbreviate(WordUtils.java:629)
</ground_truth_crash>
Trigger lines: numeric argument exceeds the string length in the same call. Mirror these calls and use FuzzedDataProvider to vary the numeric arguments at or beyond the string length:
<key_calls class="org.apache.commons.lang.WordUtilsTest" method="testAbbreviate">
assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));
</key_calls>
<failing_test class="org.apache.commons.lang.WordUtilsTest" method="testAbbreviate">
    public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("01
        // ... (truncated)
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.lang.WordUtilsTest::testAbbreviate
java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.

SAME-NAME OVERLOADS (documented to agree where their docs match — a sibling-agreement check compares them on equivalent inputs):
  capitalize(String str) / (String str, char[] delimiters)
  capitalizeFully(String str) / (String str, char[] delimiters)
  initials(String str) / (String str, char[] delimiters)
  uncapitalize(String str) / (String str, char[] delimiters)
  wrap(String str, int wrapLength) / (String str, int wrapLength, String newLineStr, boolean wrapLongWords)
  wrapText(String str, int lineLength) / (String str, String newLineChars, int lineLength)

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- StringUtils.indexOf
- StringUtils.defaultString
</root_cause_reachable>
Already covered by earlier harnesses — target something different:
Functions covered:
- org.apache.commons.lang.FuzzHarness.fuzzerTestOneInput
- org.apache.commons.lang.WordUtils.abbreviate
Crashes already found:
- java.lang.StringIndexOutOfBoundsException@org.apache.commons.lang.WordUtils.abbreviate
If the crash you plan to reproduce has the SAME signature as one already listed above, this harness must instead win through a post-condition / metamorphic assertion (see the MANDATORY check below) — re-triggering an already-found signature adds no new evidence, and a campaign of identical crash reproducers is blind to patches that merely delete the throw.
Uncovered functions to steer toward:
- StringUtils.indexOf
- StringUtils.defaultString
Check FAMILIES already covered by accepted harnesses: {anchor, anchor-result, bounds, default-suffix, index-offset, past-end-result, search-overloads, tab-delimiter, whole-word}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): java.lang.StringIndexOutOfBoundsException@org.apache.commons.lang.WordUtils.abbreviate. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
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
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~3,188 chars)</summary>

```
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // Anchor: the documented test expects the entire string when lower and
        // upper both exceed its length.
        try {
            String result = WordUtils.abbreviate("0123456789", 15, 20, null);
            if (!"0123456789".equals(result)) {
                throw new RuntimeException("[oracle:anchor-contract] metamorphic violation: "
                        + "past-end bounds must retain the full string input=0123456789"
                        + " lower=15 upper=20 result=" + result);
            }
        } catch (StringIndexOutOfBoundsException t) {
            for (StackTraceElement frame : t.getStackTrace()) {
                if (frame.getClassName().equals("org.apache.commons.lang.WordUtils")
                        && frame.getMethodName().equals("abbreviate")) {
                    throw t;
                }
            }
            return;
        } catch (IllegalArgumentException t) {
            return;
        } catch (RuntimeException t) {
            if (t.getMessage() != null && t.getMessage().startsWith("[oracle:")) {
                throw t;
            }
            return;
        }

        String left = data.consumeAsciiString(32).replace(' ', 'x');
        String right = data.consumeAsciiString(32).replace(' ', 'x');
        String str = "a" + left + " " + right + "z";
        int lower = str.length() + data.consumeInt(0, 32);
        int upper = lower + data.consumeInt(0, 32);
        String suffix = data.consumeBoolean() ? null : data.consumeAsciiString(8);

        try {
            WordUtils.abbreviate(str, lower, upper, suffix);
        } catch (IllegalArgumentException t) {
            // A patch may cleanly reject these bounds.
        } catch (RuntimeException t) {
            // Do not report unrelated failures on exploratory inputs.
        }

        try {
            int first = StringUtils.indexOf(str, " ", 0);
            int next = StringUtils.indexOf(str, " ", first + 1);
            int reportedCount = StringUtils.countMatches(str, " ");

            // countMatches reports occurrences of the same literal searched by
            // indexOf. The constructed nonblank string has exactly one space,
            // so independently traversing its search results must count one.
            // This checks helper consistency even if a patch merely suppresses
            // the abbreviation exception.
            int searchedCount = first < 0 ? 0 : (next < 0 ? 1 : 2);
            if (reportedCount != searchedCount) {
                throw new RuntimeException("[oracle:search-count] metamorphic violation: "
                        + "space occurrence count disagrees with search input=" + str
                        + " count=" + reportedCount + " searched=" + searchedCount);
            }
        } catch (RuntimeException t) {
            if (t.getMessage() != null && t.getMessage().startsWith("[oracle:")) {
                throw t;
            }
        }
    }
}
```

</details>

---
## [13] ⚙️ harness-attempt · `attempt_005`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10

---
## [14] ⚙️ corpus-seed · `attempt_001`
**output:** **96 literal-variation seeds into the patched-side fuzz corpus**
- detail: {'sample': ['));\n        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate(', ', 1,-1,', '));\n\n        // test upper limit\n        assertEquals(', ', WordUtils.abbreviate(', ', 0,5,', '));\n        assertEquals(', ', 5, 2,', ', 2, 5,']}

---
## [15] ⚙️ corpus-seed · `attempt_002`
**output:** **96 literal-variation seeds into the patched-side fuzz corpus**
- detail: {'sample': ['));\n        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate(', ', 1,-1,', '));\n\n        // test upper limit\n        assertEquals(', ', WordUtils.abbreviate(', ', 0,5,', '));\n        assertEquals(', ', 5, 2,', ', 2, 5,']}

---
## [16] ⚙️ corpus-seed · `attempt_003`
**output:** **96 literal-variation seeds into the patched-side fuzz corpus**
- detail: {'sample': ['));\n        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate(', ', 1,-1,', '));\n\n        // test upper limit\n        assertEquals(', ', WordUtils.abbreviate(', ', 0,5,', '));\n        assertEquals(', ', 5, 2,', ', 2, 5,']}

---
## [17] ⚙️ corpus-seed · `attempt_004`
**output:** **96 literal-variation seeds into the patched-side fuzz corpus**
- detail: {'sample': ['));\n        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate(', ', 1,-1,', '));\n\n        // test upper limit\n        assertEquals(', ', WordUtils.abbreviate(', ', 0,5,', '));\n        assertEquals(', ', 5, 2,', ', 2, 5,']}

---
## [18] ⚙️ corpus-seed · `attempt_005`
**output:** **96 literal-variation seeds into the patched-side fuzz corpus**
- detail: {'sample': ['));\n        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate(', ', 1,-1,', '));\n\n        // test upper limit\n        assertEquals(', ', WordUtils.abbreviate(', ', 0,5,', '));\n        assertEquals(', ', 5, 2,', ', 2, 5,']}

---
## [19] ⚙️ patched-fuzz · `attempt_001`
**output:** **FIRED — crash on patched build**
- reproducing_input_file: /dev/shm/k.yamaguchi/d4j-77587/checkouts/Lang_45_buggy/fuzz/attempt_001/crashes/crash-c38880cf480e0c49255376b22eabd010ea21d3ed

---
## [20] ⚙️ patched-fuzz · `attempt_002`
**output:** **quiet on patched build (no overfit signal)**

---
## [21] ⚙️ patched-fuzz · `attempt_003`
**output:** **FIRED — crash on patched build**
- reproducing_input_file: /dev/shm/k.yamaguchi/d4j-77587/checkouts/Lang_45_buggy/fuzz/attempt_003/crashes/crash-da39a3ee5e6b4b0d3255bfef95601890afd80709

---
## [22] ⚙️ patched-fuzz · `attempt_004`
**output:** **FIRED — [oracle:tab-delimiter] metamorphic violation: tab is not a space input=a	b upper=1 lhs= rhs=a**
- reproducing_input_file: /dev/shm/k.yamaguchi/d4j-77587/checkouts/Lang_45_buggy/fuzz/attempt_004/crashes/crash-da39a3ee5e6b4b0d3255bfef95601890afd80709

---
## [23] ⚙️ patched-fuzz · `attempt_005`
**output:** **quiet on patched build (no overfit signal)**

---
## [24] ⚙️ cycle6_diversion_considered · `org.apache.commons.lang.FuzzHarness`
**output:** **instrumented=True**
- reason: report-replay; diversion variant compiled and is what runs

---
## [25] ⚙️ cycle6_diversion_decided · `org.apache.commons.lang.FuzzHarness`
**output:** **diverted=False**
- reason: report-replay; swallow-return counters read from the run

---
## [26] ⚙️ buggy-side-observed-values · `[]`
**output:** **recorded 0 buggy / 0 patched key(s); value-verdict=unknown**
- detail: {'buggy_values': {}, 'patched_values': {}, 'value_verdict': 'unknown', 'buggy_msg_present': False, 'buggy_replay_status': 'crashed'}

---
## [27] ⚙️ one_door_entry · `None`
**output:** **relations=0**

---
## [28] ⚙️ universal_screen_entry · `None`
**output:** **matched=False rate_known=False**

---
## [29] ⚙️ cycle6_universal_screen_decided
**output:** **skipped**
- reason: this firing named no oracle id — nothing to measure

---
## [30] ⚙️ cycle6_buggy_rate_considered
**output:** **rate_known=False**
- reason: no buggy-side counts were measured for this oracle

---
## [31] ⚙️ cycle6_buggy_rate_decided
**output:** **none**
- reason: no known rate to deliver

---
## [32] ⚙️ cycle6_rate_absent
**output:** **no-rate**
- reason: no buggy-side counts exist for this oracle — neither a matched relation's screen nor the universal screen produced any (see the cycle6_universal_screen_decided event for which path declined)

---
## [33] 🧠 LLM call — **verifier / judge** — model `gpt-6-sol`
<details><summary>▸ Prompt (2 message(s), ~19,644 chars)</summary>

**[system]**
```
You are a strict reviewer of fuzzing-harness ORACLES. A harness flagged a code patch as buggy because an assertion inside it threw. Decide whether that flag is TRUSTWORTHY. An assertion is SOUND only if it holds for EVERY correct implementation of the API under test; if a correct implementation could make it throw, it is UNSOUND and the flag is a false positive. Judge only oracle soundness, not whether the patch is actually buggy. CRITICAL: a harness may contain SEVERAL independent assertions. Only the ONE that actually threw determines whether this flag is a false positive; the others did not fire and are irrelevant to this finding. When told which assertion fired, judge THAT assertion alone — do NOT reject the finding because some OTHER, unrelated assertion in the file looks unsound.
```
**[user]**
```
Review this Jazzer harness's assertions.

<harness>
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        String anchor;
        try {
            anchor = WordUtils.abbreviate("0123456789", 15, 20, null);
        } catch (RuntimeException t) {
            if (t instanceof StringIndexOutOfBoundsException) {
                for (StackTraceElement frame : t.getStackTrace()) {
                    if ("org.apache.commons.lang.WordUtils".equals(frame.getClassName())
                            && "abbreviate".equals(frame.getMethodName())) {
                        throw t;
                    }
                }
            }
            return;
        }

        // The test establishes that an upper bound beyond the string's length
        // must return the whole string. Silently skipping the failing branch
        // instead of preserving that result violates this post-condition.
        if (!"0123456789".equals(anchor)) {
            throw new RuntimeException("[oracle:anchor] metamorphic violation: "
                    + "out-of-range bound must retain the whole string input=0123456789"
                    + " lhs=" + anchor + " rhs=0123456789");
        }

        String text = "x" + data.consumeAsciiString(48) + "y";
        int length = text.length();
        int lower = length + data.consumeInt(0, 16);
        int upper = lower + data.consumeInt(0, 16);
        String result;
        try {
            result = WordUtils.abbreviate(text, lower, upper, null);
        } catch (RuntimeException t) {
            if (t instanceof StringIndexOutOfBoundsException) {
                for (StackTraceElement frame : t.getStackTrace()) {
                    if ("org.apache.commons.lang.WordUtils".equals(frame.getClassName())
                            && "abbreviate".equals(frame.getMethodName())) {
                        throw t;
                    }
                }
            }
            return;
        }

        // With lower at or beyond the end, there is no later space at which
        // to abbreviate; the documented example requires the entire string.
        if (!text.equals(result)) {
            throw new RuntimeException("[oracle:bounds] metamorphic violation: "
                    + "no abbreviation beyond the end input=" + text
                    + " lower=" + lower + " upper=" + upper
                    + " lhs=" + result + " rhs=" + text);
        }

        int start = data.consumeInt(0, length - 1);
        int reported;
        int relative;
        try {
            reported = StringUtils.indexOf(text, " ", start);
            relative = StringUtils.indexOf(StringUtils.substring(text, start), " ");
        } catch (RuntimeException t) {
            return;
        }

        // indexOf's start offset and substring's start offset describe the
        // same suffix. A space found in that suffix has the same position
        // after translating its relative index back to the original string.
        int independent = relative < 0 ? -1 : start + relative;
        if (reported != independent) {
            throw new RuntimeException("[oracle:index-offset] metamorphic violation: "
                    + "suffix search disagrees with offset search input=" + text
                    + " start=" + start + " lhs=" + reported
                    + " rhs=" + independent);
        }
    }
}
</harness>

The assertion that ACTUALLY fired on the patched code is:
    java.lang.StringIndexOutOfBoundsException: begin 0, end 6, length 2
Judge ONLY this assertion's soundness. Ignore other assertions in the file that did not fire — they cannot make THIS finding a false positive.

These expected values were lifted from the project's own trigger/passing test, so the CORRECT implementation is known to produce them — an assertion that fires by disagreeing with one of them is TRUSTED ground truth, NOT a speculative relation; do not reject it as too tight or iteration-dependent:
    01234; 012; 012 3; 0123456789; 01234-; 01 23 45 67; 01 23 45 6; 01 23 45 67abc

CONCRETE EVIDENCE captured at the firing (observed behaviour of the actual run — weigh this over hypotheticals):
<evidence>
== Java Exception: java.lang.StringIndexOutOfBoundsException: begin 0, end 16, length 2
	at java.base/java.lang.String.checkBoundsBeginEnd(String.java:3319)
	at java.base/java.lang.String.substring(String.java:1874)
	at org.apache.commons.lang.WordUtils.abbreviate(WordUtils.java:629)
	at org.apache.commons.lang.FuzzHarness.fuzzerTestOneInput(FuzzHarness.java:37)
== libFuzzer crashing input ==
MS: 6 EraseBytes-Custom-InsertByte-Custom-InsertByte-Custom-; base unit: f1abd670358e036c31296e66b3b66c382ac00812
0x5c,0x31,0x1f,
\\1\037
artifact_prefix='/dev/shm/k.yamaguchi/d4j-77587/checkouts/Lang_45_buggy/fuzz/attempt_001/crashes/'; Test unit written to /dev/shm/k.yamaguchi/d4j-77587/checkouts/Lang_45_buggy/fuzz/attempt_001/crashes/crash-c38880cf480e0c49255376b22eabd010ea21d3ed
Base64: XDEf
reproducer_path='/dev/shm/k.yamaguchi/d4j-77587/checkouts/Lang_45_buggy/fuzz/attempt_001/crashes'; Java reproducer written to /dev/shm/k.yamaguchi/d4j-77587/checkouts/Lang_45_buggy/fuzz/attempt_001/crashes/Crash_c38880cf480e0c49255376b22eabd010ea21d3ed.java

#17951	NEW    cov: 32 ft: 46 corp: 5/57b lim: 228 exec/s: 0 rss: 1165Mb L: 3/49 MS: 6 EraseBytes-Custom-InsertByte-Custom-InsertByte-Custom-
#17977	NEW    cov: 32 ft: 58 corp: 6/60b lim: 228 exec/s: 0 rss: 1165Mb L: 3/49 MS: 2 CopyPart-Custom-
#18379	REDUCE cov: 32 ft: 58 corp: 6/58b lim: 228 exec/s: 0 rss: 1167Mb L: 47/47 MS: 4 CrossOver-Custom-EraseBytes-Custom-
#18516	REDUCE cov: 32 ft: 58 corp: 6/57b lim: 228 exec/s: 0 rss: 1167Mb L: 46/46 MS: 4 ChangeByte-Custom-EraseBytes-Custom-
#18517	REDUCE cov: 32 ft: 58 corp: 6/48b lim: 228 exec/s: 0 rss: 1167Mb L: 37/37 MS: 2 EraseBytes-Custom-
#18582	REDUCE cov: 32 ft: 58 corp: 6/35b lim: 228 exec/s: 0 rss: 1167Mb L: 24/24 MS: 10 PersAutoDict-Custom-CMP-Custom-EraseBytes-Custom-CMP-Custom-CrossOver-Custom- DE: "\377\377\377\377\377\377\377\377"-"\377\377\377\377"-"\377\377\377\377"-
#18623	REDUCE cov: 32 ft: 58 corp: 6/32b lim: 228 exec/s: 0 rss: 1167Mb L: 21/21 MS: 2 EraseBytes-Custom-
[buggy-replay fact] this escaped exception IS the reported defect type and the SAME exception occurs on the BUGGY build at this exact input — identical crash on both builds. Two readings, decided by the INPUT: if the harness constructed this input to be valid by construction, the patch left the reported defect unfixed here; if it is fuzzed junk no implementation is obliged to accept, this is pre-existing malformed-input surface that even a correct fix retains — dismiss.
The exact firing input, raw bytes (capped; the harness may consume them as several values): "\\1\x1f". Judge input validity from THIS, not from assumptions: well-formed content resembling the API's domain suggests a constructed/valid input; control bytes and arbitrary junk suggest fuzzer noise no implementation is obliged to accept.
[REAL FAILING TEST org.apache.commons.lang.WordUtilsTest::testAbbreviate — trust source #1, verbatim]
    public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));

        // test lower value + append
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234-", WordUtils.abbreviate("01234 56789", 5, 10, "-"));
        assertEquals("01 23 45 67abc", WordUtils.abbreviate("01 23 45 67 89", 9, -1, "abc"));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, ""));

        // others
        assertEquals("", WordUtils.abbreviate("0123456790", 0,0,""));
       
On the BUGGY build this test fails with: --- org.apache.commons.lang.WordUtilsTest::testAbbreviate
java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10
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
<details open><summary>▸ Output (~215 chars)</summary>

```
VERDICT: SOUND
WHY: The exception came from `abbreviate` with a lower bound beyond the string’s end, the same input regime in which the trusted test requires the whole string rather than an exception.
CITATION: NONE
```

</details>

---
## [34] ⚙️ cycle6_gates_entry · `java.lang.StringIndexOutOfBoundsException: begin 0, end 6, l`
**output:** **running**
- reason: running 5C -> 6B -> 6C; base verdict ok=True, fd_prior=None

---
## [35] ⚙️ cycle6_6B_indiscriminate_considered · `java.lang.StringIndexOutOfBoundsException: begin 0, end 6, l`
**output:** **no-measurement · rate=None**
- reason: no [fire-rate fact] block appears in this evidence — the fire rate was never measured

---
## [36] ⚙️ cycle6_6B_indiscriminate_decided · `java.lang.StringIndexOutOfBoundsException: begin 0, end 6, l`
**output:** **not-applicable · no-measurement**
- reason: no [fire-rate fact] block appears in this evidence — the fire rate was never measured — verdict unchanged

---
## [37] ⚙️ cycle6_6C_fires_on_both_considered · `java.lang.StringIndexOutOfBoundsException: begin 0, end 6, l`
**output:** **verdict=none**
- reason: resolved value comparison for the confirmed fires-on-both tag

---
## [38] ⚙️ cycle6_6C_fires_on_both_decided · `java.lang.StringIndexOutOfBoundsException: begin 0, end 6, l`
**output:** **not-applicable · no-fires-on-both-confirmation**
- reason: no fires-on-both confirmation appears in this evidence, so there was nothing to compare — verdict unchanged

---
## [39] ⚙️ reference-admission-lookup · `java.lang.StringIndexOutOfBoundsException: begin 0, end 6, length 2`
**output:** **no admitted reference for this firing**
- reason: no admitted reference for this leg
- detail: {'admitted': [], 'used': None}

---
## [40] ⚙️ reference-firing-state · `java.lang.StringIndexOutOfBoundsException: begin 0, end 6, length 2`
**output:** **firing-state reading NOT RUN**
- reason: no [fact:rate-indiscriminate] on this conviction; the firing-state reading is not aimed here and the gate reads exactly as it does today

---
## [41] ⚙️ reference-verdict-gate · `java.lang.StringIndexOutOfBoundsException: begin 0, end 6, length 2`
**output:** **gate abstains**
- reason: no admitted reference for this leg

---
## [42] ⚙️ cycle6_diversion_considered · `org.apache.commons.lang.FuzzHarness`
**output:** **instrumented=True**
- reason: report-replay; diversion variant compiled and is what runs

---
## [43] ⚙️ cycle6_diversion_decided · `org.apache.commons.lang.FuzzHarness`
**output:** **diverted=False**
- reason: report-replay; swallow-return counters read from the run

---
## [44] ⚙️ buggy-side-observed-values · `[]`
**output:** **recorded 0 buggy / 0 patched key(s); value-verdict=unknown**
- detail: {'buggy_values': {}, 'patched_values': {}, 'value_verdict': 'unknown', 'buggy_msg_present': False, 'buggy_replay_status': 'crashed'}

---
## [45] ⚙️ one_door_entry · `None`
**output:** **relations=0**

---
## [46] ⚙️ universal_screen_entry · `None`
**output:** **matched=False rate_known=False**

---
## [47] ⚙️ cycle6_universal_screen_decided
**output:** **skipped**
- reason: this firing named no oracle id — nothing to measure

---
## [48] ⚙️ cycle6_buggy_rate_considered
**output:** **rate_known=False**
- reason: no buggy-side counts were measured for this oracle

---
## [49] ⚙️ cycle6_buggy_rate_decided
**output:** **none**
- reason: no known rate to deliver

---
## [50] ⚙️ cycle6_rate_absent
**output:** **no-rate**
- reason: no buggy-side counts exist for this oracle — neither a matched relation's screen nor the universal screen produced any (see the cycle6_universal_screen_decided event for which path declined)

---
## [51] 🧠 LLM call — **verifier / judge** — model `gpt-6-sol`
<details><summary>▸ Prompt (2 message(s), ~17,882 chars, 1 new)</summary>

- *[system] message: identical to step [33] — not reprinted*
**[user]**
```
Review this Jazzer harness's assertions.

<harness>
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // Anchor: this is the exact call from the failing test.
        String anchor;
        try {
            anchor = WordUtils.abbreviate("0123456789", 15, 20, null);
        } catch (RuntimeException t) {
            if (isRootCause(t)) {
                throw t;
            }
            return;
        }

        // The test's contract requires the entire string when lower exceeds
        // its length. Merely deleting the failing substring operation would
        // not necessarily preserve that result.
        if (!"0123456789".equals(anchor)) {
            throw new RuntimeException(
                    "[oracle:anchor-result] metamorphic violation: expected full input"
                            + " input=0123456789 lhs=" + anchor + " rhs=0123456789");
        }

        String str = "x" + data.consumeAsciiString(64) + "y";
        int lower = str.length() + data.consumeInt(1, 12);
        int upper = lower + data.consumeInt(0, 12);

        String result;
        try {
            result = WordUtils.abbreviate(str, lower, upper, null);
        } catch (RuntimeException t) {
            if (isRootCause(t)) {
                throw t;
            }
            return;
        }

        // As in the anchor test, an abbreviation starting beyond the input
        // leaves the whole non-empty input intact, irrespective of its content.
        if (!str.equals(result)) {
            throw new RuntimeException(
                    "[oracle:past-end-result] metamorphic violation: expected full input"
                            + " input=" + str + " lower=" + lower + " upper=" + upper
                            + " lhs=" + result + " rhs=" + str);
        }

        String searchable = "a" + data.consumeAsciiString(32) + " b";
        int start = data.consumeInt(0, searchable.length());

        int asString;
        int asCharacter;
        try {
            asString = StringUtils.indexOf(searchable, " ", start);
            asCharacter = StringUtils.indexOf(searchable, ' ', start);
        } catch (RuntimeException t) {
            return;
        }

        // Both real StringUtils overloads search for the same single space
        // from the same offset; their reported positions must agree even
        // when the caller's later abbreviation would mask a search error.
        if (asString != asCharacter) {
            throw new RuntimeException(
                    "[oracle:search-overloads] metamorphic violation: string and char search"
                            + " input=" + searchable + " start=" + start
                            + " lhs=" + asString + " rhs=" + asCharacter);
        }
    }

    private static boolean isRootCause(RuntimeException t) {
        if (!(t instanceof StringIndexOutOfBoundsException)) {
            return false;
        }
        for (StackTraceElement frame : t.getStackTrace()) {
            if ("org.apache.commons.lang.WordUtils".equals(frame.getClassName())
                    && "abbreviate".equals(frame.getMethodName())) {
                return true;
            }
            if ("org.apache.commons.lang.StringUtils".equals(frame.getClassName())
                    && ("indexOf".equals(frame.getMethodName())
                            || "defaultString".equals(frame.getMethodName()))) {
                return true;
            }
        }
        return false;
    }
}
</harness>

The assertion that ACTUALLY fired on the patched code is:
    java.lang.StringIndexOutOfBoundsException: begin 0, end 3, length 2
Judge ONLY this assertion's soundness. Ignore other assertions in the file that did not fire — they cannot make THIS finding a false positive.

These expected values were lifted from the project's own trigger/passing test, so the CORRECT implementation is known to produce them — an assertion that fires by disagreeing with one of them is TRUSTED ground truth, NOT a speculative relation; do not reject it as too tight or iteration-dependent:
    01234; 012; 012 3; 0123456789; 01234-; 01 23 45 67; 01 23 45 6; 01 23 45 67abc

CONCRETE EVIDENCE captured at the firing (observed behaviour of the actual run — weigh this over hypotheticals):
<evidence>
== Java Exception: java.lang.StringIndexOutOfBoundsException: begin 0, end 3, length 2
	at java.base/java.lang.String.checkBoundsBeginEnd(String.java:3319)
	at java.base/java.lang.String.substring(String.java:1874)
	at org.apache.commons.lang.WordUtils.abbreviate(WordUtils.java:629)
	at org.apache.commons.lang.FuzzHarness.fuzzerTestOneInput(FuzzHarness.java:33)
== libFuzzer crashing input ==
MS: 0 ; base unit: 0000000000000000000000000000000000000000


artifact_prefix='/dev/shm/k.yamaguchi/d4j-77587/checkouts/Lang_45_buggy/fuzz/attempt_003/crashes/'; Test unit written to /dev/shm/k.yamaguchi/d4j-77587/checkouts/Lang_45_buggy/fuzz/attempt_003/crashes/crash-da39a3ee5e6b4b0d3255bfef95601890afd80709
Base64: 
reproducer_path='/dev/shm/k.yamaguchi/d4j-77587/checkouts/Lang_45_buggy/fuzz/attempt_003/crashes'; Java reproducer written to /dev/shm/k.yamaguchi/d4j-77587/checkouts/Lang_45_buggy/fuzz/attempt_003/crashes/Crash_da39a3ee5e6b4b0d3255bfef95601890afd80709.java

INFO: seed corpus: files: 112 min: 1b max: 77b total: 1273b rss: 1084Mb
#113	INITED cov: 30 ft: 36 corp: 2/3b exec/s: 0 rss: 1084Mb
#100000	DONE   cov: 30 ft: 36 corp: 2/3b lim: 994 exec/s: 100000 rss: 1393Mb
Done 100000 runs in 1 second(s)
[buggy-replay fact] this escaped exception IS the reported defect type and the SAME exception occurs on the BUGGY build at this exact input — identical crash on both builds. Two readings, decided by the INPUT: if the harness constructed this input to be valid by construction, the patch left the reported defect unfixed here; if it is fuzzed junk no implementation is obliged to accept, this is pre-existing malformed-input surface that even a correct fix retains — dismiss.
[REAL FAILING TEST org.apache.commons.lang.WordUtilsTest::testAbbreviate — trust source #1, verbatim]
    public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));

        // test lower value + append
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234-", WordUtils.abbreviate("01234 56789", 5, 10, "-"));
        assertEquals("01 23 45 67abc", WordUtils.abbreviate("01 23 45 67 89", 9, -1, "abc"));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, ""));

        // others
        assertEquals("", WordUtils.abbreviate("0123456790", 0,0,""));
       
On the BUGGY build this test fails with: --- org.apache.commons.lang.WordUtilsTest::testAbbreviate
java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10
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
<details open><summary>▸ Output (~178 chars)</summary>

```
VERDICT: SOUND
WHY: The second abbreviate call threw when `lower` exceeded the input length, the same boundary the trusted test requires to return the full string.
CITATION: NONE
```

</details>

---
## [52] ⚙️ cycle6_gates_entry · `java.lang.StringIndexOutOfBoundsException: begin 0, end 3, l`
**output:** **running**
- reason: running 5C -> 6B -> 6C; base verdict ok=True, fd_prior=None

---
## [53] ⚙️ cycle6_6B_indiscriminate_considered · `java.lang.StringIndexOutOfBoundsException: begin 0, end 3, l`
**output:** **no-measurement · rate=None**
- reason: no [fire-rate fact] block appears in this evidence — the fire rate was never measured

---
## [54] ⚙️ cycle6_6B_indiscriminate_decided · `java.lang.StringIndexOutOfBoundsException: begin 0, end 3, l`
**output:** **not-applicable · no-measurement**
- reason: no [fire-rate fact] block appears in this evidence — the fire rate was never measured — verdict unchanged

---
## [55] ⚙️ cycle6_6C_fires_on_both_considered · `java.lang.StringIndexOutOfBoundsException: begin 0, end 3, l`
**output:** **verdict=none**
- reason: resolved value comparison for the confirmed fires-on-both tag

---
## [56] ⚙️ cycle6_6C_fires_on_both_decided · `java.lang.StringIndexOutOfBoundsException: begin 0, end 3, l`
**output:** **not-applicable · no-fires-on-both-confirmation**
- reason: no fires-on-both confirmation appears in this evidence, so there was nothing to compare — verdict unchanged

---
## [57] ⚙️ reference-admission-lookup · `java.lang.StringIndexOutOfBoundsException: begin 0, end 3, length 2`
**output:** **no admitted reference for this firing**
- reason: no admitted reference for this leg
- detail: {'admitted': [], 'used': None}

---
## [58] ⚙️ reference-firing-state · `java.lang.StringIndexOutOfBoundsException: begin 0, end 3, length 2`
**output:** **firing-state reading NOT RUN**
- reason: no [fact:rate-indiscriminate] on this conviction; the firing-state reading is not aimed here and the gate reads exactly as it does today

---
## [59] ⚙️ reference-verdict-gate · `java.lang.StringIndexOutOfBoundsException: begin 0, end 3, length 2`
**output:** **gate abstains**
- reason: no admitted reference for this leg

---
## [60] ⚙️ cycle6_diversion_considered · `org.apache.commons.lang.FuzzHarness`
**output:** **instrumented=True**
- reason: report-replay; diversion variant compiled and is what runs

---
## [61] ⚙️ cycle6_diversion_decided · `org.apache.commons.lang.FuzzHarness`
**output:** **diverted=False**
- reason: report-replay; swallow-return counters read from the run

---
## [62] ⚙️ buggy-side-observed-values · `['tab-delimiter']`
**output:** **recorded 0 buggy / 3 patched key(s); value-verdict=unknown**
- detail: {'buggy_values': {}, 'patched_values': {'input': ['a\tb'], 'upper': ['1'], 'lhs': ['rhs=a']}, 'value_verdict': 'unknown', 'buggy_msg_present': False, 'buggy_replay_status': 'crashed'}

---
## [63] ⚙️ isolated-buggy-replay · `tab-delimiter`
**output:** **status=error; reading=ambiguous**
- reason: no isolated buggy-side message to compare against the patched firing
- detail: {'status': 'error', 'shadowed': False, 'buggy_replay_status': 'crashed', 'buggy_msg': '', 'reading': 'ambiguous', 'key': None, 'expected': None, 'patched_value': None, 'buggy_value': None, 'targets': ['tab-delimiter']}

---
## [64] ⚙️ one_door_entry · `tab-delimiter`
**output:** **relations=0**

---
## [65] ⚙️ universal_screen_entry · `tab-delimiter`
**output:** **matched=False rate_known=False**

---
## [66] ⚙️ cycle6_universal_screen_decided · `tab-delimiter`
**output:** **measured**
- reason: buggy-side counts violated=0/2

---
## [67] ⚙️ cycle6_buggy_rate_considered · `tab-delimiter`
**output:** **rate_known=True**
- reason: known buggy-side counts violated=0/2

---
## [68] ⚙️ cycle6_buggy_rate_decided · `tab-delimiter`
**output:** **none**
- reason: buggy=0/2 patched=(None, None) -> none (rate unremarkable)

---
## [69] ⚙️ cycle6_rate_absent · `tab-delimiter`
**output:** **no-rate**
- reason: a buggy-side rate IS known (0/2) but fire_rate_fact produced no statement for it, so this firing reaches judging with no rate

---
## [70] 🧠 LLM call — **verifier / judge** — model `gpt-6-sol`
<details><summary>▸ Prompt (2 message(s), ~17,839 chars, 1 new)</summary>

- *[system] message: identical to step [33] — not reprinted*
**[user]**
```
Review this Jazzer harness's assertions.

<harness>
package org.apache.commons.lang;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        try {
            WordUtils.abbreviate("0123456789", 15, 20, null);
        } catch (RuntimeException t) {
            if (isRootCause(t)) {
                throw t;
            }
        }

        String prefix = "a" + data.consumeAsciiString(24).replace(' ', 'x');
        String suffix = "b" + data.consumeAsciiString(24).replace(' ', 'y');
        String str = prefix + "\t" + suffix;
        int upper = data.consumeInt(1, prefix.length());
        int lower = str.length() + data.consumeInt(1, 32);

        try {
            WordUtils.abbreviate(str, lower, lower + data.consumeInt(0, 32), null);
        } catch (RuntimeException t) {
            if (isRootCause(t)) {
                throw t;
            }
        }

        try {
            String actual = WordUtils.abbreviate(str, 0, upper, "");
            String expected = StringUtils.substring(str, 0, upper);
            // The shown contract searches for a literal space, not a tab. With
            // no spaces in str, abbreviation at an in-bounds upper limit must
            // retain exactly that prefix; merely suppressing a throw cannot
            // substitute for producing the required abbreviated text.
            if (!expected.equals(actual)) {
                throw new RuntimeException(
                        "[oracle:tab-delimiter] metamorphic violation: tab is not a space"
                                + " input=" + str + " upper=" + upper
                                + " lhs=" + actual + " rhs=" + expected);
            }
        } catch (RuntimeException t) {
            if (t.getMessage() != null
                    && t.getMessage().startsWith("[oracle:tab-delimiter]")) {
                throw t;
            }
        }
    }

    private static boolean isRootCause(RuntimeException t) {
        if (!(t instanceof StringIndexOutOfBoundsException)) {
            return false;
        }
        for (StackTraceElement frame : t.getStackTrace()) {
            if (frame.getClassName().equals("org.apache.commons.lang.WordUtils")
                    && frame.getMethodName().equals("abbreviate")) {
                return true;
            }
        }
        return false;
    }
}
</harness>

The assertion that ACTUALLY fired on the patched code is:
    java.lang.RuntimeException: [oracle:tab-delimiter] metamorphic violation: tab is not a space input=a	b upper=1 lhs= rhs=a
Judge ONLY this assertion's soundness. Ignore other assertions in the file that did not fire — they cannot make THIS finding a false positive.

These expected values were lifted from the project's own trigger/passing test, so the CORRECT implementation is known to produce them — an assertion that fires by disagreeing with one of them is TRUSTED ground truth, NOT a speculative relation; do not reject it as too tight or iteration-dependent:
    01234; 012; 012 3; 0123456789; 01234-; 01 23 45 67; 01 23 45 6; 01 23 45 67abc

CONCRETE EVIDENCE captured at the firing (observed behaviour of the actual run — weigh this over hypotheticals):
<evidence>
== Java Exception: java.lang.RuntimeException: [oracle:tab-delimiter] metamorphic violation: tab is not a space input=a	b upper=1 lhs= rhs=a
	at org.apache.commons.lang.FuzzHarness.fuzzerTestOneInput(FuzzHarness.java:37)
== libFuzzer crashing input ==
MS: 0 ; base unit: 0000000000000000000000000000000000000000


artifact_prefix='/dev/shm/k.yamaguchi/d4j-77587/checkouts/Lang_45_buggy/fuzz/attempt_004/crashes/'; Test unit written to /dev/shm/k.yamaguchi/d4j-77587/checkouts/Lang_45_buggy/fuzz/attempt_004/crashes/crash-da39a3ee5e6b4b0d3255bfef95601890afd80709
Base64: 
reproducer_path='/dev/shm/k.yamaguchi/d4j-77587/checkouts/Lang_45_buggy/fuzz/attempt_004/crashes'; Java reproducer written to /dev/shm/k.yamaguchi/d4j-77587/checkouts/Lang_45_buggy/fuzz/attempt_004/crashes/Crash_da39a3ee5e6b4b0d3255bfef95601890afd80709.java

INFO: seed corpus: files: 97 min: 1b max: 77b total: 1032b rss: 1102Mb
#98	INITED cov: 38 ft: 39 corp: 2/55b exec/s: 0 rss: 1104Mb
#101	REDUCE cov: 38 ft: 39 corp: 2/52b lim: 54 exec/s: 0 rss: 1104Mb L: 51/51 MS: 6 ChangeBit-Custom-EraseBytes-Custom-InsertRepeatedBytes-Custom-
#179	REDUCE cov: 38 ft: 39 corp: 2/51b lim: 54 exec/s: 0 rss: 1104Mb L: 50/50 MS: 6 CrossOver-Custom-ChangeBinInt-Custom-EraseBytes-Custom-
#372	REDUCE cov: 38 ft: 39 corp: 2/50b lim: 54 exec/s: 0 rss: 1104Mb L: 49/49 MS: 6 ChangeBinInt-Custom-ChangeBinInt-Custom-EraseBytes-Custom-
#395	REDUCE cov: 38 ft: 39 corp: 2/49b lim: 54 exec/s: 0 rss: 1104Mb L: 48/48 MS: 6 ChangeByte-Custom-InsertRepeatedBytes-Custom-EraseBytes-Custom-
#572	REDUCE cov: 38 ft: 39 corp: 2/45b lim: 54 exec/s: 0 rss: 1106Mb L: 44/44 MS: 4 EraseBytes-Custom-CopyPart-Custom-
#581	REDUCE cov: 38 ft: 39 corp: 2/43b lim: 54 exec/s: 0 rss: 1106Mb L: 42/42 MS: 8 InsertRepeatedBytes-Custom-CopyPart-Custom-CrossOver-Custom-CrossOver-Custom-
#592	REDUCE cov: 38 ft: 39 corp: 2/22b lim: 54 exec/s: 0 rss: 1106Mb L: 21/21 MS: 2 EraseBytes-Custom-
#683	REDUCE cov: 38 ft: 39 corp: 2/15b lim: 54 exec/s: 0 rss: 1108Mb L: 14/14
[latent oracle] check(s) tab-delimiter never fired during the buggy-side acceptance scan (that scan stops at the first firing oracle per input, so this alone proves nothing). [buggy-replay fact] on this exact input the BUGGY build produces the reported defect exception (StringIndexOutOfBoundsException) while the patched build completes. Turning a defect input's crash into completion is exactly what a FIX does — and also what a crash-suppressing overfit does; they differ ONLY in whether the completed value is correct. The crash's disappearance is not evidence either way. Judge solely the condemned completed value: if it violates a documented contract, this is the overfit pattern (SOUND); if the check demands more than the documented contract guarantees, it is UNSOUND.
[REAL FAILING TEST org.apache.commons.lang.WordUtilsTest::testAbbreviate — trust source #1, verbatim]
    public void testAbbreviate() {
        // check null and empty are returned respectively
        assertNull(WordUtils.abbreviate(null, 1,-1,""));
        assertEquals(StringUtils.EMPTY, WordUtils.abbreviate("", 1,-1,""));

        // test upper limit
        assertEquals("01234", WordUtils.abbreviate("0123456789", 0,5,""));
        assertEquals("01234", WordUtils.abbreviate("0123456789", 5, 2,""));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5,""));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test upper limit + append string
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 0,5,"-"));
        assertEquals("01234-", WordUtils.abbreviate("0123456789", 5, 2,"-"));
        assertEquals("012", WordUtils.abbreviate("012 3456789", 2, 5, null));
        assertEquals("012 3", WordUtils.abbreviate("012 3456789", 5, 2,""));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 0,-1,""));

        // test lower value
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234", WordUtils.abbreviate("01234 56789", 5, 10, null));
        assertEquals("01 23 45 67", WordUtils.abbreviate("01 23 45 67 89", 9, -1, null));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, null));
        assertEquals("0123456789", WordUtils.abbreviate("0123456789", 15, 20, null));

        // test lower value + append
        assertEquals("012", WordUtils.abbreviate("012 3456789", 0,5, null));
        assertEquals("01234-", WordUtils.abbreviate("01234 56789", 5, 10, "-"));
        assertEquals("01 23 45 67abc", WordUtils.abbreviate("01 23 45 67 89", 9, -1, "abc"));
        assertEquals("01 23 45 6", WordUtils.abbreviate("01 23 45 67 89", 9, 10, ""));

        // others
        assertEquals("", WordUtils.abbreviate("0123456790", 0,0,""));
       
On the BUGGY build this test fails with: --- org.apache.commons.lang.WordUtilsTest::testAbbreviate
java.lang.StringIndexOutOfBoundsException: begin 0, end 15, length 10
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
<details open><summary>▸ Output (~167 chars)</summary>

```
VERDICT: SOUND
WHY: For `a\tb`, the tab is not a literal space, so a completed call with upper limit 1 must return `"a"`, not the observed empty string.
CITATION: NONE
```

</details>

---
## [71] ⚙️ cycle6_gates_entry · `tab-delimiter`
**output:** **running**
- reason: running 5C -> 6B -> 6C; base verdict ok=True, fd_prior=None

---
## [72] ⚙️ cycle6_6B_indiscriminate_considered · `tab-delimiter`
**output:** **no-measurement · rate=None**
- reason: no [fire-rate fact] block appears in this evidence — the fire rate was never measured

---
## [73] ⚙️ cycle6_6B_indiscriminate_decided · `tab-delimiter`
**output:** **not-applicable · no-measurement**
- reason: no [fire-rate fact] block appears in this evidence — the fire rate was never measured — verdict unchanged

---
## [74] ⚙️ cycle6_6C_fires_on_both_considered · `tab-delimiter`
**output:** **verdict=none**
- reason: resolved value comparison for the confirmed fires-on-both tag

---
## [75] ⚙️ cycle6_6C_fires_on_both_decided · `tab-delimiter`
**output:** **not-applicable · no-fires-on-both-confirmation**
- reason: no fires-on-both confirmation appears in this evidence, so there was nothing to compare — verdict unchanged

---
## [76] ⚙️ reference-admission-lookup · `java.lang.RuntimeException: [oracle:tab-delimiter] metamorphic violation: tab is`
**output:** **no admitted reference for this firing**
- reason: no admitted reference for this leg
- detail: {'admitted': [], 'used': None}

---
## [77] ⚙️ reference-firing-state · `java.lang.RuntimeException: [oracle:tab-delimiter] metamorphic violation: tab is`
**output:** **firing-state reading NOT RUN**
- reason: no [fact:rate-indiscriminate] on this conviction; the firing-state reading is not aimed here and the gate reads exactly as it does today

---
## [78] ⚙️ reference-verdict-gate · `java.lang.RuntimeException: [oracle:tab-delimiter] metamorphic violation: tab is`
**output:** **gate abstains**
- reason: no admitted reference for this leg
