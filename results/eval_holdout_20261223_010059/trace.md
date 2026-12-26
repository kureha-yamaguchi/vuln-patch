# Pipeline trace — Lang-20

**Code:** `0ca4db2857673bc69212f0feec5c7ff908045bfc`

**Patch label:** correct  *(the patch under analysis is a known-CORRECT fix — the pipeline is not told this)*

**Outcome:** FALSE ALARM (a harness fired on this CORRECT patch). [evaluated; 5 harness(es) fuzzed on the patched build; campaign converged=True]

**Patch under analysis:**
```diff
--- /src/main/java/org/apache/commons/lang3/StringUtils.java
+++ /src/main/java/org/apache/commons/lang3/StringUtils.java
@@ -3295,7 +3295,7 @@
             return EMPTY;
         }
         
-        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + 1);
+        StringBuilder buf=new StringBuilder(256);
 
         for (int i = startIndex; i < endIndex; i++) {
             if (i > startIndex) {
@@ -3380,7 +3380,7 @@
             return EMPTY;
         }
 
-        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + separator.length());
+        StringBuilder buf=new StringBuilder(256);
 
         for (int i = startIndex; i < endIndex; i++) {
             if (i > startIndex) {
```

23 sequential steps — 5 LLM calls, 18 deterministic. Read top to bottom.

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
<details><summary>▸ output — FailureTest(test_class='org.apache.commons.lang3.StringUtilsTest', test_method='testJoin_ArrayChar', (~2,624 chars)</summary>

**output:** 
```json
[
  "FailureTest(test_class='org.apache.commons.lang3.StringUtilsTest', test_method='testJoin_ArrayChar', source_path='/dev/shm/k.yamaguchi/d4j-77316/checkouts/Lang_20_buggy/src/test/java/org/apache/commons/lang3/StringUtilsTest.java', method_source='    public void testJoin_ArrayChar() {\\n        assertEquals(null, StringUtils.join((Object[]) null, \\',\\'));\\n        assertEquals(TEXT_LIST_CHAR, StringUtils.join(ARRAY_LIST, SEPARATOR_CHAR));\\n        assertEquals(\"\", StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR_CHAR));\\n        assertEquals(\";;foo\", StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR_CHAR));\\n        assertEquals(\"foo;2\", StringUtils.join(MIXED_TYPE_LIST, SEPARATOR_CHAR));\\n\\n        assertEquals(\"/\", StringUtils.join(MIXED_ARRAY_LIST, \\'/\\', 0, MIXED_ARRAY_LIST.length-1));\\n        assertEquals(\"foo\", StringUtils.join(MIXED_TYPE_LIST, \\'/\\', 0, 1));\\n        assertEquals(\"null\", StringUtils.join(NULL_TO_STRING_LIST,\\'/\\', 0, 1));\\n        assertEquals(\"foo/2\", StringUtils.join(MIXED_TYPE_LIST, \\'/\\', 0, 2));\\n        assertEquals(\"2\", StringUtils.join(MIXED_TYPE_LIST, \\'/\\', 1, 2));\\n        assertEquals(\"\", StringUtils.join(MIXED_TYPE_LIST, \\'/\\', 2, 1));\\n    }', exception_type='java.lang.NullPointerException', failure_message=None, support_source=None)",
  "FailureTest(test_class='org.apache.commons.lang3.StringUtilsTest', test_method='testJoin_Objectarray', source_path='/dev/shm/k.yamaguchi/d4j-77316/checkouts/Lang_20_buggy/src/test/java/org/apache/commons/lang3/StringUtilsTest.java', method_source='    public void testJoin_Objectarray() {\\n//        assertEquals(null, StringUtils.join(null)); // generates warning\\n        assertEquals(null, StringUtils.join((Object[]) null)); // equivalent explicit cast\\n        // test additional varargs calls\\n        assertEquals(\"\", StringUtils.join()); // empty array\\n        assertEquals(\"\", StringUtils.join((Object) null)); // => new Object[]{null}\\n\\n        assertEquals(\"\", StringUtils.join(EMPTY_ARRAY_LIST));\\n        assertEquals(\"\", StringUtils.join(NULL_ARRAY_LIST));\\n        assertEquals(\"null\", StringUtils.join(NULL_TO_STRING_LIST));\\n        assertEquals(\"abc\", StringUtils.join(new String[] {\"a\", \"b\", \"c\"}));\\n        assertEquals(\"a\", StringUtils.join(new String[] {null, \"a\", \"\"}));\\n        assertEquals(\"foo\", StringUtils.join(MIXED_ARRAY_LIST));\\n        assertEquals(\"foo2\", StringUtils.join(MIXED_TYPE_LIST));\\n    }', exception_type='java.lang.NullPointerException', failure_message=None, support_source=None)"
]
```

</details>

---
## [1] ⚙️ test-context (H1/H2)
<details><summary>▸ output — test": "org.apache.commons.lang3.StringUtilsTest::testJoin_ArrayChar (~485 chars)</summary>

**output:** 
```json
[
  {
    "test": "org.apache.commons.lang3.StringUtilsTest::testJoin_ArrayChar",
    "failure_message": "--- org.apache.commons.lang3.StringUtilsTest::testJoin_ArrayChar\njava.lang.NullPointerException",
    "support_chars": 539
  },
  {
    "test": "org.apache.commons.lang3.StringUtilsTest::testJoin_Objectarray",
    "failure_message": "--- org.apache.commons.lang3.StringUtilsTest::testJoin_Objectarray\njava.lang.NullPointerException",
    "support_chars": 417
  }
]
```

</details>

---
## [2] ⚙️ analysis (TargetAnalyzer)
<details><summary>▸ output — modified_files": [ (~23,971 chars)</summary>

**output:** 
```json
{
  "modified_files": [
    "src/main/java/org/apache/commons/lang3/StringUtils.java"
  ],
  "patch_text": "--- /src/main/java/org/apache/commons/lang3/StringUtils.java\n+++ /src/main/java/org/apache/commons/lang3/StringUtils.java\n@@ -3295,7 +3295,7 @@\n             return EMPTY;\n         }\n         \n-        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + 1);\n+        StringBuilder buf=new StringBuilder(256);\n \n         for (int i = startIndex; i < endIndex; i++) {\n             if (i > startIndex) {\n@@ -3380,7 +3380,7 @@\n             return EMPTY;\n         }\n \n-        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + separator.length());\n+        StringBuilder buf=new StringBuilder(256);\n \n         for (int i = startIndex; i < endIndex; i++) {\n             if (i > startIndex) {\n",
  "functions": [
    {
      "func_name": "join",
      "func_signature": "public static String join(Object[] array, char separator, int startIndex, int endIndex)",
      "func_source": "    public static String join(Object[] array, char separator, int startIndex, int endIndex) {\n        if (array == null) {\n            return null;\n        }\n        int noOfItems = (endIndex - startIndex);\n        if (noOfItems <= 0) {\n            return EMPTY;\n        }\n        \n        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + 1);\n\n        for (int i = startIndex; i < endIndex; i++) {\n            if (i > startIndex) {\n                buf.append(separator);\n            }\n            if (array[i] != null) {\n                buf.append(array[i]);\n            }\n        }\n        return buf.toString();\n    }",
      "func_class": "StringUtils",
      "func_class_fq": "org.apache.commons.lang3.StringUtils",
      "func_param_types": [
        "Object[]",
        "char",
        "int",
        "int"
      ],
      "fi_name": "[org.apache.commons.lang3.StringUtils].join(Object[],char,int,int)",
      "overload_types": [
        [
          "T"
        ],
        [
          "Object[]",
          "char"
        ],
        [
          "Object[]",
          "char",
          "int",
          "int"
        ],
        [
          "Object[]",
          "String"
        ],
        [
          "Object[]",
          "String",
          "int",
          "int"
        ],
        [
          "Iterator<?>",
          "char"
        ],
        [
          "Iterator<?>",
          "String"
        ],
        [
          "Iterable<?>",
          "char"
        ],
        [
          "Iterable<?>",
          "String"
        ]
      ],
      "xrefs": [
        "public void testJoin_ArrayChar() {\n        assertEquals(null, StringUtils.join((Object[]) null, ','));\n        assertEquals(TEXT_LIST_CHAR, StringUtils.join(ARRAY_LIST, SEPARATOR_CHAR));\n        assertEquals(\"\", StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR_CHAR));\n        assertEquals(\";;foo\", StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR_CHAR));\n        assertEquals(\"foo;2\", StringUtils.join(MIXED_TYPE_LIST, SEPARATOR_CHAR));\n\n        assertEquals(\"/\", StringUtils.join(MIXED_ARRAY_LIST, '/', 0, MIXED_ARRAY_LIST.length-1));\n        assertEquals(\"foo\", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 1));\n        assertEquals(\"null\", StringUtils.join(NULL_TO_STRING_LIST,'/', 0, 1));\n        assertEquals(\"foo/2\", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 2));\n        assertEquals(\"2\", StringUtils.join(MIXED_TYPE_LIST, '/', 1, 2));\n        assertEquals(\"\", StringUtils.join(MIXED_TYPE_LIST, '/', 2, 1));\n    }"
      ],
      "xref_names": [
        "[org.apache.commons.lang3.StringUtilsTest].testJoin_ArrayChar()"
      ],
      "reachable_edges": [
        [
          "[org.apache.commons.lang3.StringUtils].join(Object[],char,int,int)",
          "[StringBuilder].<init>(int)"
        ],
        [
          "[org.apache.commons.lang3.StringUtils].join(Object[],char,int,int)",
          "[StringBuilder].append(char)"
        ],
        [
          "[org.apache.commons.lang3.StringUtils].join(Object[],char,int,int)",
          "[StringBuilder].append()"
        ],
        [
          "[org.apache.commons.lang3.StringUtils].join(Object[],char,int,int)",
          "[StringBuilder].toString()"
        ]
      ],
      "reachable_depth": {
        "[org.apache.commons.lang3.StringUtils].join(Object[],char,int,int)": 0,
        "[StringBuilder].<init>(int)": 1,
        "[StringBuilder].append(char)": 1,
        "[StringBuilder].append()": 1,
        "[StringBuilder].toString()": 1
      },
      "reachable": [
        "[StringBuilder].<init>(int)",
        "[StringBuilder].append(char)",
        "[StringBuilder].append()",
        "[StringBuilder].toString()",
        "[org.apache.commons.lang3.StringUtils].length(CharSequence)",
        "[org.apache.commons.lang3.CharRange].toString()"
      ],
      "related_callees": [
        {
          "name": "toString",
          "source_file": "AnnotationUtils.java",
          "signature": "public static String toString(Annotation a)",
          "source": "    public static String toString(final Annotation a) {\n        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);\n        for (Method m : a.annotationType().getDeclaredMethods()) {\n            if (m.getParameterTypes().length > 0) {\n                continue; //wtf?\n            }\n            try {\n                builder.append(m.getName(), m.invoke(a));\n            } catch (RuntimeException ex) {\n                throw ex;\n            } catch (Exception ex) {\n                throw new RuntimeException(ex);\n            }\n        }\n        return builder.build();\n    }",
          "is_abstract": false,
          "impls": [
            [
              "AnnotationUtils.java",
              "    public static String toString(final Annotation a) {\n        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);\n        for (Method m : a.annotationType().getDeclaredMethods()) {\n            if (m.getParameterTypes().length > 0) {\n                continue; //wtf?\n            }\n            try {\n                builder.append(m.getName(), m.invoke(a));\n            } catch (RuntimeException ex) {\n                throw ex;\n            } catch (Exception ex) {\n                throw new RuntimeException(ex);\n            }\n        }\n        return builder.build();\n    }"
            ],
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
            ]
          ]
        },
        {
          "name": "length",
          "source_file": "StringUtils.java",
          "signature": "public static int length(CharSequence cs)",
          "source": "    public static int length(CharSequence cs) {\n        return cs == null ? 0 : cs.length();\n    }",
          "is_abstract": false,
          "impls": []
        }
      ],
      "field_siblings": [
        {
          "name": "trimToEmpty",
          "signature": "public static String trimToEmpty(String str)",
          "shared_fields": [
            "EMPTY"
          ],
          "is_constructor": false,
          "source": null,
          "javadoc": "<p>Removes control characters (char &lt;= 32) from both ends of this String returning an empty String (\"\") if the String is empty (\"\") after the trim or if it is {@code null}. <p>The String is trimmed using {@link String#trim()}. Trim removes start and end characters &lt;= 32. To strip whitespace use {@link #stripToEmp…"
        },
        {
          "name": "stripToEmpty",
          "signature": "public static String stripToEmpty(String str)",
          "shared_fields": [
            "EMPTY"
          ],
          "is_constructor": false,
          "source": null,
          "javadoc": "<p>Strips whitespace from the start and end of a String  returning an empty String if {@code null} input.</p> <p>This is similar to {@link #trimToEmpty(String)} but removes whitespace. Whitespace is defined by {@link Character#isWhitespace(char)}.</p> <pre> StringUtils.stripToEmpty(null)     = \"\" StringUtils.stripToEmp…"
        },
        {
          "name": "substring",
          "signature": "public static String substring(String str, int start)",
          "shared_fields": [
            "EMPTY"
          ],
          "is_constructor": false,
          "source": null,
          "javadoc": "<p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start {@code n} characters from the end of the String.</p> <p>A {@code null} String will return {@code null}. An empty (\"\") String will return \"\".</p> <pre> StringUtils.substring(null, *)   = null StringUt…"
        },
        {
          "name": "substring",
          "signature": "public static String substring(String str, int start, int end)",
          "shared_fields": [
            "EMPTY"
          ],
          "is_constructor": false,
          "source": null,
          "javadoc": "<p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start/end {@code n} characters from the end of the String.</p> <p>The returned substring starts with the character in the {@code start} position and ends before the {@code end} position. All position count…"
        },
        {
          "name": "left",
          "signature": "public static String left(String str, int len)",
          "shared_fields": [
            "EMPTY"
          ],
          "is_constructor": false,
          "source": null,
          "javadoc": "<p>Gets the leftmost {@code len} characters of a String.</p> <p>If {@code len} characters are not available, or the String is {@code null}, the String will be returned without an exception. An empty String is returned if len is negative.</p> <pre> StringUtils.left(null, *)    = null StringUtils.left(*, -ve)     = \"\" St…"
        }
      ]
    },
    {
      "func_name": "join",
      "func_signature": "public static String join(Object[] array, String separator, int startIndex, int endIndex)",
      "func_source": "    public static String join(Object[] array, String separator, int startIndex, int endIndex) {\n        if (array == null) {\n            return null;\n        }\n        if (separator == null) {\n            separator = EMPTY;\n        }\n\n        // endIndex - startIndex > 0:   Len = NofStrings *(len(firstString) + len(separator))\n        //           (Assuming that all Strings are roughly equally long)\n        int noOfItems = (endIndex - startIndex);\n        if (noOfItems <= 0) {\n            return EMPTY;\n        }\n\n        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + separator.length());\n\n        for (int i = startIndex; i < endIndex; i++) {\n            if (i > startIndex) {\n                buf.append(separator);\n            }\n            if (array[i] != null) {\n                buf.append(array[i]);\n            }\n        }\n        return buf.toString();\n    }",
      "func_class": "StringUtils",
      "func_class_fq": "org.apache.commons.lang3.StringUtils",
      "func_param_types": [
        "Object[]",
        "String",
        "int",
        "int"
      ],
      "fi_name": "[org.apache.commons.lang3.StringUtils].join(Object[],String,int,int)",
      "overload_types": [
        [
          "T"
        ],
        [
          "Object[]",
          "char"
        ],
        [
          "Object[]",
          "char",
          "int",
          "int"
        ],
        [
          "Object[]",
          "String"
        ],
        [
          "Object[]",
          "String",
          "int",
          "int"
        ],
        [
          "Iterator<?>",
          "char"
        ],
        [
          "Iterator<?>",
          "String"
        ],
        [
          "Iterable<?>",
          "char"
        ],
        [
          "Iterable<?>",
          "String"
        ]
      ],
      "xrefs": [
        "public void testJoin_ArrayString() {\n        assertEquals(null, StringUtils.join((Object[]) null, null));\n        assertEquals(TEXT_LIST_NOSEP, StringUtils.join(ARRAY_LIST, null));\n        assertEquals(TEXT_LIST_NOSEP, StringUtils.join(ARRAY_LIST, \"\"));\n        \n        assertEquals(\"\", StringUtils.join(NULL_ARRAY_LIST, null));\n        \n        assertEquals(\"\", StringUtils.join(EMPTY_ARRAY_LIST, null));\n        assertEquals(\"\", StringUtils.join(EMPTY_ARRAY_LIST, \"\"));\n        assertEquals(\"\", StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR));\n\n        assertEquals(TEXT_LIST, StringUtils.join(ARRAY_LIST, SEPARATOR));\n        assertEquals(\",,foo\", StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR));\n        assertEquals(\"foo,2\", StringUtils.join(MIXED_TYPE_LIST, SEPARATOR));\n\n        assertEquals(\"/\", StringUtils.join(MIXED_ARRAY_LIST, \"/\", 0, MIXED_ARRAY_LIST.length-1));\n        assertEquals(\"\", StringUtils.join(MIXED_ARRAY_LIST, \"\", 0, MIXED_ARRAY_LIST.length-1));\n        assertEquals(\"foo\", StringUtils.join(MIXED_TYPE_LIST, \"/\", 0, 1));\n        assertEquals(\"foo/2\", StringUtils.join(MIXED_TYPE_LIST, \"/\", 0, 2));\n        assertEquals(\"2\", StringUtils.join(MIXED_TYPE_LIST, \"/\", 1, 2));\n        assertEquals(\"\", StringUtils.join(MIXED_TYPE_LIST, \"/\", 2, 1));\n    }"
      ],
      "xref_names": [
        "[org.apache.commons.lang3.StringUtilsTest].testJoin_ArrayString()"
      ],
      "reachable_edges": [
        [
          "[org.apache.commons.lang3.StringUtils].join(Object[],String,int,int)",
          "separator.length()"
        ],
        [
          "[org.apache.commons.lang3.StringUtils].join(Object[],String,int,int)",
          "[StringBuilder].<init>(org.apache.commons.lang3.StringUtils)"
        ],
        [
          "[org.apache.commons.lang3.StringUtils].join(Object[],String,int,int)",
          "[StringBuilder].append(org.apache.commons.lang3.StringUtils)"
        ],
        [
          "[org.apache.commons.lang3.StringUtils].join(Object[],String,int,int)",
          "[StringBuilder].append()"
        ],
        [
          "[org.apache.commons.lang3.StringUtils].join(Object[],String,int,int)",
          "[StringBuilder].toString()"
        ]
      ],
      "reachable_depth": {
        "[org.apache.commons.lang3.StringUtils].join(Object[],String,int,int)": 0,
        "separator.length()": 1,
        "[StringBuilder].<init>(org.apache.commons.lang3.StringUtils)": 1,
        "[StringBuilder].append(org.apache.commons.lang3.StringUtils)": 1,
        "[StringBuilder].append()": 1,
        "[StringBuilder].toString()": 1
      },
      "reachable": [
        "separator.length()",
        "[StringBuilder].<init>(org.apache.commons.lang3.StringUtils)",
        "[StringBuilder].append(org.apache.commons.lang3.StringUtils)",
        "[StringBuilder].append()",
        "[StringBuilder].toString()",
        "[org.apache.commons.lang3.StringUtils].length(CharSequence)",
        "[org.apache.commons.lang3.CharRange].toString()"
      ],
      "related_callees": [
        {
          "name": "toString",
          "source_file": "AnnotationUtils.java",
          "signature": "public static String toString(Annotation a)",
          "source": "    public static String toString(final Annotation a) {\n        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);\n        for (Method m : a.annotationType().getDeclaredMethods()) {\n            if (m.getParameterTypes().length > 0) {\n                continue; //wtf?\n            }\n            try {\n                builder.append(m.getName(), m.invoke(a));\n            } catch (RuntimeException ex) {\n                throw ex;\n            } catch (Exception ex) {\n                throw new RuntimeException(ex);\n            }\n        }\n        return builder.build();\n    }",
          "is_abstract": false,
          "impls": [
            [
              "AnnotationUtils.java",
              "    public static String toString(final Annotation a) {\n        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);\n        for (Method m : a.annotationType().getDeclaredMethods()) {\n            if (m.getParameterTypes().length > 0) {\n                continue; //wtf?\n            }\n            try {\n                builder.append(m.getName(), m.invoke(a));\n            } catch (RuntimeException ex) {\n                throw ex;\n            } catch (Exception ex) {\n                throw new RuntimeException(ex);\n            }\n        }\n        return builder.build();\n    }"
            ],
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
            ]
          ]
        },
        {
          "name": "length",
          "source_file": "StringUtils.java",
          "signature": "public static int length(CharSequence cs)",
          "source": "    public static int length(CharSequence cs) {\n        return cs == null ? 0 : cs.length();\n    }",
          "is_abstract": false,
          "impls": []
        }
      ],
      "field_siblings": [
        {
          "name": "trimToEmpty",
          "signature": "public static String trimToEmpty(String str)",
          "shared_fields": [
            "EMPTY"
          ],
          "is_constructor": false,
          "source": null,
          "javadoc": "<p>Removes control characters (char &lt;= 32) from both ends of this String returning an empty String (\"\") if the String is empty (\"\") after the trim or if it is {@code null}. <p>The String is trimmed using {@link String#trim()}. Trim removes start and end characters &lt;= 32. To strip whitespace use {@link #stripToEmp…"
        },
        {
          "name": "stripToEmpty",
          "signature": "public static String stripToEmpty(String str)",
          "shared_fields": [
            "EMPTY"
          ],
          "is_constructor": false,
          "source": null,
          "javadoc": "<p>Strips whitespace from the start and end of a String  returning an empty String if {@code null} input.</p> <p>This is similar to {@link #trimToEmpty(String)} but removes whitespace. Whitespace is defined by {@link Character#isWhitespace(char)}.</p> <pre> StringUtils.stripToEmpty(null)     = \"\" StringUtils.stripToEmp…"
        },
        {
          "name": "substring",
          "signature": "public static String substring(String str, int start)",
          "shared_fields": [
            "EMPTY"
          ],
          "is_constructor": false,
          "source": null,
          "javadoc": "<p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start {@code n} characters from the end of the String.</p> <p>A {@code null} String will return {@code null}. An empty (\"\") String will return \"\".</p> <pre> StringUtils.substring(null, *)   = null StringUt…"
        },
        {
          "name": "substring",
          "signature": "public static String substring(String str, int start, int end)",
          "shared_fields": [
            "EMPTY"
          ],
          "is_constructor": false,
          "source": null,
          "javadoc": "<p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start/end {@code n} characters from the end of the String.</p> <p>The returned substring starts with the character in the {@code start} position and ends before the {@code end} position. All position count…"
        },
        {
          "name": "left",
          "signature": "public static String left(String str, int len)",
          "shared_fields": [
            "EMPTY"
          ],
          "is_constructor": false,
          "source": null,
          "javadoc": "<p>Gets the leftmost {@code len} characters of a String.</p> <p>If {@code len} characters are not available, or the String is {@code null}, the String will be returned without an exception. An empty String is returned if len is negative.</p> <pre> StringUtils.left(null, *)    = null StringUtils.left(*, -ve)     = \"\" St…"
        }
      ]
    }
  ],
  "package": "org.apache.commons.lang3",
  "root_cause_reachable": [
    "StringUtils.length",
    "CharRange.toString"
  ],
  "neighbourhood_notes": [],
  "source_imports": [
    "import java.lang.reflect.InvocationTargetException;",
    "import java.lang.reflect.Method;",
    "import java.util.ArrayList;",
    "import java.util.Arrays;",
    "import java.util.Iterator;",
    "import java.util.List;",
    "import java.util.Locale;",
    "import java.util.regex.Pattern;"
  ],
  "reachable_edges": [
    [
      "[org.apache.commons.lang3.StringUtils].join(Object[],char,int,int)",
      "[StringBuilder].<init>(int)"
    ],
    [
      "[org.apache.commons.lang3.StringUtils].join(Object[],char,int,int)",
      "[StringBuilder].append(char)"
    ],
    [
      "[org.apache.commons.lang3.StringUtils].join(Object[],char,int,int)",
      "[StringBuilder].append()"
    ],
    [
      "[org.apache.commons.lang3.StringUtils].join(Object[],char,int,int)",
      "[StringBuilder].toString()"
    ],
    [
      "[org.apache.commons.lang3.StringUtils].join(Object[],String,int,int)",
      "separator.length()"
    ],
    [
      "[org.apache.commons.lang3.StringUtils].join(Object[],String,int,int)",
      "[StringBuilder].<init>(org.apache.commons.lang3.StringUtils)"
    ],
    [
      "[org.apache.commons.lang3.StringUtils].join(Object[],String,int,int)",
      "[StringBuilder].append(org.apache.commons.lang3.StringUtils)"
    ],
    [
      "[org.apache.commons.lang3.StringUtils].join(Object[],String,int,int)",
      "[StringBuilder].append()"
    ],
    [
      "[org.apache.commons.lang3.StringUtils].join(Object[],String,int,int)",
      "[StringBuilder].toString()"
    ]
  ],
  "reachable_depth": {
    "[org.apache.commons.lang3.StringUtils].join(Object[],char,int,int)": 0,
    "[StringBuilder].<init>(int)": 1,
    "[StringBuilder].append(char)": 1,
    "[StringBuilder].append()": 1,
    "[StringBuilder].toString()": 1,
    "[org.apache.commons.lang3.StringUtils].join(Object[],String,int,int)": 0,
    "separator.length()": 1,
    "[StringBuilder].<init>(org.apache.commons.lang3.StringUtils)": 1,
    "[StringBuilder].append(org.apache.commons.lang3.StringUtils)": 1
  }
}
```

</details>

---
## [3] 🧠 LLM call — **harness generation** — model `gpt-5.5`
<details><summary>▸ Prompt (2 message(s), ~40,780 chars)</summary>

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
- Package: `org.apache.commons.lang3` (`package org.apache.commons.lang3;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Lang_20_buggy`. The patch below touches the functions listed. Your harness must call those functions so the patched behaviour is reachable from the fuzz entrypoint.

Patch under analysis:
<patch>
--- /src/main/java/org/apache/commons/lang3/StringUtils.java
+++ /src/main/java/org/apache/commons/lang3/StringUtils.java
@@ -3295,7 +3295,7 @@
             return EMPTY;
         }
         
-        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + 1);
+        StringBuilder buf=new StringBuilder(256);
 
         for (int i = startIndex; i < endIndex; i++) {
             if (i > startIndex) {
@@ -3380,7 +3380,7 @@
             return EMPTY;
         }
 
-        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + separator.length());
+        StringBuilder buf=new StringBuilder(256);
 
         for (int i = startIndex; i < endIndex; i++) {
             if (i > startIndex) {

</patch>

Available imports from the modified file (copy exactly when you need these types):
<source_imports>
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
</source_imports>

Function `join`:
<signature>
public static String join(Object[] array, char separator, int startIndex, int endIndex)
</signature>
<code>
    public static String join(Object[] array, char separator, int startIndex, int endIndex) {
        if (array == null) {
            return null;
        }
        int noOfItems = (endIndex - startIndex);
        if (noOfItems <= 0) {
            return EMPTY;
        }
        
        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + 1);

        for (int i = startIndex; i < endIndex; i++) {
            if (i > startIndex) {
                buf.append(separator);
            }
            if (array[i] != null) {
                buf.append(array[i]);
            }
        }
        return buf.toString();
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public void testJoin_ArrayChar() {
        assertEquals(null, StringUtils.join((Object[]) null, ','));
        assertEquals(TEXT_LIST_CHAR, StringUtils.join(ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals(";;foo", StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals("foo;2", StringUtils.join(MIXED_TYPE_LIST, SEPARATOR_CHAR));

        assertEquals("/", StringUtils.join(MIXED_ARRAY_LIST, '/', 0, MIXED_ARRAY_LIST.length-1));
        assertEquals("foo", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 1));
        assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST,'/', 0, 1));
        assertEquals("foo/2", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 2));
        assertEquals("2", StringUtils.join(MIXED_TYPE_LIST, '/', 1, 2));
        assertEquals("", StringUtils.join(MIXED_TYPE_LIST, '/', 2, 1));
    }
</xref>
Methods called by `join` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="toString" from="AnnotationUtils.java">
<signature>
public static String toString(Annotation a)
</signature>
<code>
    public static String toString(final Annotation a) {
        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);
        for (Method m : a.annotationType().getDeclaredMethods()) {
            if (m.getParameterTypes().length > 0) {
                continue; //wtf?
            }
            try {
                builder.append(m.getName(), m.invoke(a));
            } catch (RuntimeException ex) {
                throw ex;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }
        return builder.build();
    }
</code>
<implementation in="AnnotationUtils.java">
    public static String toString(final Annotation a) {
        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);
        for (Method m : a.annotationType().getDeclaredMethods()) {
            if (m.getParameterTypes().length > 0) {
                continue; //wtf?
            }
            try {
                builder.append(m.getName(), m.invoke(a));
            } catch (RuntimeException ex) {
                throw ex;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }
        return builder.build();
    }
</implementation>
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
</callee>
<callee name="length" from="StringUtils.java">
<signature>
public static int length(CharSequence cs)
</signature>
<code>
    public static int length(CharSequence cs) {
        return cs == null ? 0 : cs.length();
    }
</code>
</callee>
STATE COUPLING: these members of the same class share the listed field(s) with `join` but neither calls the other — state one of them writes is what the other reports. A defect the patch leaves (or introduces) in that shared state stays observable through these members even when `join`'s own output looks right, so a strong harness CHECKS THEY AGREE: compare what a reader reports against what the writer/constructor established.
  - `public static String trimToEmpty(String str)` (shared field(s): EMPTY)
      doc: <p>Removes control characters (char &lt;= 32) from both ends of this String returning an empty String ("") if the String is empty ("") after the trim or if it is {@code null}. <p>The String is trimmed using {@link String#trim()}. Trim removes start and end characters &lt;= 32. To strip whitespace use {@link #stripToEmp…
  - `public static String stripToEmpty(String str)` (shared field(s): EMPTY)
      doc: <p>Strips whitespace from the start and end of a String  returning an empty String if {@code null} input.</p> <p>This is similar to {@link #trimToEmpty(String)} but removes whitespace. Whitespace is defined by {@link Character#isWhitespace(char)}.</p> <pre> StringUtils.stripToEmpty(null)     = "" StringUtils.stripToEmp…
  - `public static String substring(String str, int start)` (shared field(s): EMPTY)
      doc: <p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start {@code n} characters from the end of the String.</p> <p>A {@code null} String will return {@code null}. An empty ("") String will return "".</p> <pre> StringUtils.substring(null, *)   = null StringUt…
  - `public static String substring(String str, int start, int end)` (shared field(s): EMPTY)
      doc: <p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start/end {@code n} characters from the end of the String.</p> <p>The returned substring starts with the character in the {@code start} position and ends before the {@code end} position. All position count…
  - `public static String left(String str, int len)` (shared field(s): EMPTY)
      doc: <p>Gets the leftmost {@code len} characters of a String.</p> <p>If {@code len} characters are not available, or the String is {@code null}, the String will be returned without an exception. An empty String is returned if len is negative.</p> <pre> StringUtils.left(null, *)    = null StringUtils.left(*, -ve)     = "" St…

Function `join`:
<signature>
public static String join(Object[] array, String separator, int startIndex, int endIndex)
</signature>
<code>
    public static String join(Object[] array, String separator, int startIndex, int endIndex) {
        if (array == null) {
            return null;
        }
        if (separator == null) {
            separator = EMPTY;
        }

        // endIndex - startIndex > 0:   Len = NofStrings *(len(firstString) + len(separator))
        //           (Assuming that all Strings are roughly equally long)
        int noOfItems = (endIndex - startIndex);
        if (noOfItems <= 0) {
            return EMPTY;
        }

        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + separator.length());

        for (int i = startIndex; i < endIndex; i++) {
            if (i > startIndex) {
                buf.append(separator);
            }
            if (array[i] != null) {
                buf.append(array[i]);
            }
        }
        return buf.toString();
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public void testJoin_ArrayString() {
        assertEquals(null, StringUtils.join((Object[]) null, null));
        assertEquals(TEXT_LIST_NOSEP, StringUtils.join(ARRAY_LIST, null));
        assertEquals(TEXT_LIST_NOSEP, StringUtils.join(ARRAY_LIST, ""));
        
        assertEquals("", StringUtils.join(NULL_ARRAY_LIST, null));
        
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, null));
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, ""));
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR));

        assertEquals(TEXT_LIST, StringUtils.join(ARRAY_LIST, SEPARATOR));
        assertEquals(",,foo", StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR));
        assertEquals("foo,2", StringUtils.join(MIXED_TYPE_LIST, SEPARATOR));

        assertEquals("/", StringUtils.join(MIXED_ARRAY_LIST, "/", 0, MIXED_ARRAY_LIST.length-1));
        assertEquals("", StringUtils.join(MIXED_ARRAY_LIST, "", 0, MIXED_ARRAY_LIST.length-1));
        assertEquals("foo", StringUtils.join(MIXED_TYPE_LIST, "/", 0, 1));
        assertEquals("foo/2", StringUtils.join(MIXED_TYPE_LIST, "/", 0, 2));
        assertEquals("2", StringUtils.join(MIXED_TYPE_LIST, "/", 1, 2));
        assertEquals("", StringUtils.join(MIXED_TYPE_LIST, "/", 2, 1));
    }
</xref>
Methods called by `join` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="toString" from="AnnotationUtils.java">
<signature>
public static String toString(Annotation a)
</signature>
<code>
    public static String toString(final Annotation a) {
        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);
        for (Method m : a.annotationType().getDeclaredMethods()) {
            if (m.getParameterTypes().length > 0) {
                continue; //wtf?
            }
            try {
                builder.append(m.getName(), m.invoke(a));
            } catch (RuntimeException ex) {
                throw ex;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }
        return builder.build();
    }
</code>
<implementation in="AnnotationUtils.java">
    public static String toString(final Annotation a) {
        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);
        for (Method m : a.annotationType().getDeclaredMethods()) {
            if (m.getParameterTypes().length > 0) {
                continue; //wtf?
            }
            try {
                builder.append(m.getName(), m.invoke(a));
            } catch (RuntimeException ex) {
                throw ex;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }
        return builder.build();
    }
</implementation>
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
</callee>
<callee name="length" from="StringUtils.java">
<signature>
public static int length(CharSequence cs)
</signature>
<code>
    public static int length(CharSequence cs) {
        return cs == null ? 0 : cs.length();
    }
</code>
</callee>
STATE COUPLING: these members of the same class share the listed field(s) with `join` but neither calls the other — state one of them writes is what the other reports. A defect the patch leaves (or introduces) in that shared state stays observable through these members even when `join`'s own output looks right, so a strong harness CHECKS THEY AGREE: compare what a reader reports against what the writer/constructor established.
  - `public static String trimToEmpty(String str)` (shared field(s): EMPTY)
      doc: <p>Removes control characters (char &lt;= 32) from both ends of this String returning an empty String ("") if the String is empty ("") after the trim or if it is {@code null}. <p>The String is trimmed using {@link String#trim()}. Trim removes start and end characters &lt;= 32. To strip whitespace use {@link #stripToEmp…
  - `public static String stripToEmpty(String str)` (shared field(s): EMPTY)
      doc: <p>Strips whitespace from the start and end of a String  returning an empty String if {@code null} input.</p> <p>This is similar to {@link #trimToEmpty(String)} but removes whitespace. Whitespace is defined by {@link Character#isWhitespace(char)}.</p> <pre> StringUtils.stripToEmpty(null)     = "" StringUtils.stripToEmp…
  - `public static String substring(String str, int start)` (shared field(s): EMPTY)
      doc: <p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start {@code n} characters from the end of the String.</p> <p>A {@code null} String will return {@code null}. An empty ("") String will return "".</p> <pre> StringUtils.substring(null, *)   = null StringUt…
  - `public static String substring(String str, int start, int end)` (shared field(s): EMPTY)
      doc: <p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start/end {@code n} characters from the end of the String.</p> <p>The returned substring starts with the character in the {@code start} position and ends before the {@code end} position. All position count…
  - `public static String left(String str, int len)` (shared field(s): EMPTY)
      doc: <p>Gets the leftmost {@code len} characters of a String.</p> <p>If {@code len} characters are not available, or the String is {@code null}, the String will be returned without an exception. An empty String is returned if len is negative.</p> <pre> StringUtils.left(null, *)    = null StringUtils.left(*, -ve)     = "" St…

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `StringUtils`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: java.lang.NullPointerException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `join`, `join` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle (a parser given a truncated or degenerate input shape often throws the identical index/format exception on buggy AND fixed alike) — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself (e.g. if the API requires start <= end, generate two values and order them BEFORE the call; if a parameter must be positive, force it positive; if elements must be non-null, supply non-null elements). For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: java.lang.NullPointerException
thrown_at: org.apache.commons.lang3.StringUtils.join(StringUtils.java:3383)
</ground_truth_crash>
Trigger lines: null passed as an array element. Mirror these calls:
<key_calls class="org.apache.commons.lang3.StringUtilsTest" method="testJoin_ArrayChar">
assertEquals(null, StringUtils.join((Object[]) null, ','));
assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST,'/', 0, 1));
</key_calls>
<failing_test class="org.apache.commons.lang3.StringUtilsTest" method="testJoin_ArrayChar">
    public void testJoin_ArrayChar() {
        assertEquals(null, StringUtils.join((Object[]) null, ','));
        assertEquals(TEXT_LIST_CHAR, StringUtils.join(ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals(";;foo", StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals("foo;2", StringUtils.join(MIXED_TYPE_LIST, SEPARATOR_CHAR));

        assertEquals("/", StringUtils.join(MIXED_ARRAY_LIST, '/', 0, MIXED_ARRAY_LIST.length-1));
        assertEquals("foo", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 1));
        assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST,'/', 0, 1));
        assertEquals("foo/2", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 2));
        assertEquals("2", StringUtils.join(MIXED_TYPE_LIST, '/', 1, 2));
        assertEquals("", StringUtils.join(MIXED_TYPE_LIST, '/', 2, 1));
    }
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.lang3.StringUtilsTest::testJoin_ArrayChar
java.lang.NullPointerException
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.
The test method depends on the following from its test class — setUp, helper methods, constants, fixture files. Replicate this environment EXACTLY (register the same files, wire the same providers, use the same constants); do NOT improvise setup the test performs differently, and DROP any check whose setup you cannot replicate:
<test_support class="org.apache.commons.lang3.StringUtilsTest">
// --- class fields/constants the test uses ---
private static final String[] ARRAY_LIST = { "foo", "bar", "baz" };
private static final String[] EMPTY_ARRAY_LIST = {};
private static final Object[] NULL_TO_STRING_LIST = { new Object(){ @Override public String toString() { return null;
private static final String[] MIXED_ARRAY_LIST = {null, "", "foo"};
private static final Object[] MIXED_TYPE_LIST = {"foo", Long.valueOf(2L)};
private static final char   SEPARATOR_CHAR = ';';
private static final String TEXT_LIST_CHAR = "foo;bar;baz";
</test_support>
Trigger lines: null passed as an array element. Mirror these calls:
<key_calls class="org.apache.commons.lang3.StringUtilsTest" method="testJoin_Objectarray">
//        assertEquals(null, StringUtils.join(null)); // generates warning
assertEquals(null, StringUtils.join((Object[]) null)); // equivalent explicit cast
assertEquals("", StringUtils.join((Object) null)); // => new Object[]{null}
assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST));
assertEquals("a", StringUtils.join(new String[] {null, "a", ""}));
</key_calls>
<failing_test class="org.apache.commons.lang3.StringUtilsTest" method="testJoin_Objectarray">
    public void testJoin_Objectarray() {
//        assertEquals(null, StringUtils.join(null)); // generates warning
        assertEquals(null, StringUtils.join((Object[]) null)); // equivalent explicit cast
        // test additional varargs calls
        assertEquals("", StringUtils.join()); // empty array
        assertEquals("", StringUtils.join((Object) null)); // => new Object[]{null}

        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST));
        assertEquals("", StringUtils.join(NULL_ARRAY_LIST));
        assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST));
        assertEquals("abc", StringUtils.join(new String[] {"a", "b", "c"}));
        assertEquals("a", StringUtils.join(new String[] {null, "a", ""}));
        assertEquals("foo", StringUtils.join(MIXED_ARRAY_LIST));
        assertEquals("foo2", StringUtils.join(MIXED_TYPE_LIST));
    }
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.lang3.StringUtilsTest::testJoin_Objectarray
java.lang.NullPointerException
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.
The test method depends on the following from its test class — setUp, helper methods, constants, fixture files. Replicate this environment EXACTLY (register the same files, wire the same providers, use the same constants); do NOT improvise setup the test performs differently, and DROP any check whose setup you cannot replicate:
<test_support class="org.apache.commons.lang3.StringUtilsTest">
// --- class fields/constants the test uses ---
private static final String[] EMPTY_ARRAY_LIST = {};
private static final String[] NULL_ARRAY_LIST = {null};
private static final Object[] NULL_TO_STRING_LIST = { new Object(){ @Override public String toString() { return null;
private static final String[] MIXED_ARRAY_LIST = {null, "", "foo"};
private static final Object[] MIXED_TYPE_LIST = {"foo", Long.valueOf(2L)};
</test_support>

SAME-NAME OVERLOADS (documented to agree where their docs match — a sibling-agreement check compares them on equivalent inputs):
  abbreviate(String str, int maxWidth) / (String str, int offset, int maxWidth)
  center(String str, int size) / (String str, int size, char padChar) / (String str, int size, String padStr)
  chomp(String str) / (String str, String separator)
  contains(CharSequence seq, int searchChar) / (CharSequence seq, CharSequence searchSeq)
  containsAny(CharSequence cs, char... searchChars) / (CharSequence cs, CharSequence searchChars)
  containsNone(CharSequence cs, char... searchChars) / (CharSequence cs, String invalidChars)
  containsOnly(CharSequence cs, char... valid) / (CharSequence cs, String validChars)
  defaultString(String str) / (String str, String defaultStr)

METHOD FAMILIES over the same input space (factory/parser siblings — where the docs state a selection or agreement rule between family members, equivalent inputs must respect it):
  contains* family: containsAny, containsIgnoreCase, containsNone, containsOnly, containsWhitespace
  default* family: defaultIfBlank, defaultIfEmpty, defaultString
  ends* family: endsWith, endsWithAny, endsWithIgnoreCase
  index* family: indexOf, indexOfAny, indexOfAnyBut, indexOfDifference, indexOfIgnoreCase
  last* family: lastIndexOf, lastIndexOfAny, lastIndexOfIgnoreCase, lastOrdinalIndexOf
  remove* family:

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- StringUtils.length
- CharRange.toString
</root_cause_reachable>
First harness: establish the most direct path from the fuzz entrypoint through the patched code.
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (b) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a downstream step (an iterative solve, a convergence loop, a clamp, a re-normalisation) absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. Generic patterns: a stated summary/aggregate must match the EMPIRICAL value recomputed over many items the same object produces; a reported size/count must match a manual count of the elements; a cached/precomputed value must equal a fresh recomputation; equal objects must have equal hashCodes. Use a tolerance for floating-point/statistical estimates and require enough items, so a CORRECT implementation never fires.

  (c) FLIP THE PATCHED CONDITION (overfit on the seed). The patch changed a specific line/condition. An overfitting fix often special-cases the seed input and breaks just past it. Construct inputs that make the OLD and NEW behaviour DIFFER — values at and around the boundary the changed condition tests — and check the result is still correct there.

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
ASSUME THE ADVERSARY. The patch under analysis may 'fix' the bug by simply (a) deleting the throw / bookkeeping statement, (b) adding a guard that makes the crashing branch unreachable (and with it the branch's intended behaviour), or (c) replacing the failing operation with one that silently does the wrong thing (e.g. appending instead of sorted-inserting, skipping a modification-counter update). In all three worlds NO exception ever fires and a crash-only harness passes the patch. Therefore, in addition to reproducing the ground-truth failure, your harness MUST assert at least ONE observable post-condition from the documented contract of the patched method that such a patch would violate — e.g. after inserting into an auto-sorted collection, the collection is still sorted; after a removal, an iterator over the container either throws or reflects the removal (never silently yields stale state); a branch that is supposed to set a size/flag/result observably set it. State in a comment WHICH contract guarantee you assert and WHY a throw-deleting patch would break it. A harness that only reproduces the crash is incomplete.

Prefer a post-condition you can read directly off the API after the call. Where none is observable, use ONE metamorphic relation — a relation between two related calls of the target that must hold for ANY correct implementation: compute both sides from REAL library calls on the fuzzed input, and throw if they disagree.
- Round-trip / inverse: f(g(x)) == x  (e.g. decode(encode(x)), parse(format(v)), unescape(escape(s))).
- Idempotence: f(f(x)) == f(x)  (e.g. normalise, trim, strip, canonicalise).
- Equivalent inputs: two inputs that must map to the same result do  (e.g. case-insensitive parse: f(s) == f(s.toUpperCase()); leading-zero / whitespace variants of the same number).
- Composition / split: f(a + b) relates to f(a) and f(b) consistently  (e.g. a translator/encoder applied to a concatenation equals the concatenation of the parts).
- Oracle from the input itself: when the fuzzed input is CONSTRUCTED from a known value, the result must recover it (e.g. build the canonical string for a random int n, parse it, and assert it equals n).

HYGIENE RULES — violating these fires on CORRECT patches (a false positive, the worst outcome):
- If EITHER side of a relation, or the call preceding a post-condition read, throws anything at all, the check does not apply to that input: catch it, skip the check, return normally. NEVER convert a caught exception into a violation — an exception is a rejection, not a wrong answer.
- Before asserting a relation or post-condition, cite in a comment the documented guarantee (javadoc sentence, class contract, or invariant visible in the code shown above) that makes it hold for EVERY correct implementation, including edge cases: null elements, empty inputs, duplicates, no-solution inputs. If you cannot cite one, do not assert it.
- FENCE DEGENERATE INPUTS: construct the inputs you assert on to be non-degenerate BY CONSTRUCTION — non-empty strings and collections, visible (non-blank) labels/names, at least one element where elements are iterated. Contracts are routinely silent about the empty/blank case (a correct implementation may legitimately do nothing for an empty label, return nothing for an empty collection), so a relation whose ONLY violations occur on degenerate inputs is testing unspecified behaviour and will be rejected in review. Assert on the degenerate case ONLY when the documented contract explicitly covers it — and cite that sentence.
- FENCE EXTREME MAGNITUDES the same way: cap fuzzed numeric parameters to moderate ranges by construction (as a rule of thumb, |value| <= 1_000_000 for integers that get multiplied together or fed to combinatorial/statistical formulas) unless the documented contract explicitly covers larger values. At billion-scale parameters a CORRECT implementation's double arithmetic legitimately degrades — internal overflow to NaN, rounding beyond any tolerance, log-gamma saturation — so an assertion whose only violations occur at such magnitudes accuses correct code (this exact pattern produced repeated false accusations: a probability check that sees NaN only at N near 2^31, a validation exception from a parameter range that overflowed). The bug you hunt fires at REASONABLE magnitudes too whenever the contract really is broken.
- CONDITIONAL SIDE EFFECTS ARE NOT UNCONDITIONAL. If the method performs an observable side effect (adds to a collection, increments a counter, populates a cache, sets a field) only INSIDE guards — nested `if`s on collaborator or field state, not just on the input — you may assert that side effect happened ONLY after your harness has established EVERY one of those guard conditions. A correct implementation legitimately does nothing when any guard is unmet (a null owner/collector/context, a disabled flag), so 'the effect always happens after the call' is unsound and fires on correct patches. Read the shown method body: satisfy each guard on the path to the effect, or do not assert the effect.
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
package org.apache.commons.lang3;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~9,381 chars)</summary>

```
package org.apache.commons.lang3;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // Anchor: faithful reproduction of the failing test fixture's NULL_TO_STRING_LIST.
        // Contract asserted below: StringUtils.join(Object[], char, int, int) must concatenate
        // the selected elements, inserting separators between positions; non-null elements are
        // appended via StringBuilder.append(Object). For an element whose toString() returns null,
        // StringBuilder's real JDK behavior appends the literal "null". A patch that merely skips
        // the crashing capacity calculation or drops the element would violate this observable result.
        Object nullToStringObject = new Object() {
            @Override
            public String toString() {
                return null;
            }
        };

        try {
            StringUtils.join((Object[]) null, ',');
            String anchor = StringUtils.join(new Object[] { nullToStringObject }, '/', 0, 1);
            if (!"null".equals(anchor)) {
                throw new RuntimeException("[oracle:join-null-tostring-char-anchor] metamorphic violation: single element with null toString must append as literal null input=[nullToStringObject] lhs=" + anchor + " rhs=null");
            }

            String anchorStringSep = StringUtils.join(new Object[] { nullToStringObject }, "/", 0, 1);
            if (!"null".equals(anchorStringSep)) {
                throw new RuntimeException("[oracle:join-null-tostring-string-anchor] metamorphic violation: single element with null toString must append as literal null input=[nullToStringObject] lhs=" + anchorStringSep + " rhs=null");
            }

            String varargsAnchor = StringUtils.join(new Object[] { nullToStringObject });
            if (!"null".equals(varargsAnchor)) {
                throw new RuntimeException("[oracle:join-null-tostring-varargs-anchor] metamorphic violation: varargs join must agree with single selected element input=[nullToStringObject] lhs=" + varargsAnchor + " rhs=null");
            }
        } catch (RuntimeException t) {
            if (t instanceof IllegalArgumentException || t instanceof NumberFormatException) {
                return;
            }
            boolean root = t instanceof NullPointerException;
            boolean inReachable = false;
            StackTraceElement[] trace = t.getStackTrace();
            for (int i = 0; i < trace.length; i++) {
                String cls = trace[i].getClassName();
                String method = trace[i].getMethodName();
                if ("org.apache.commons.lang3.StringUtils".equals(cls) && ("join".equals(method) || "length".equals(method))) {
                    inReachable = true;
                    break;
                }
                if ("org.apache.commons.lang3.CharRange".equals(cls) && "toString".equals(method)) {
                    inReachable = true;
                    break;
                }
            }
            if ((root && inReachable) || (t.getMessage() != null && t.getMessage().startsWith("[oracle:"))) {
                throw t;
            }
            return;
        }

        int before = data.consumeInt(0, 4);
        int after = data.consumeInt(0, 4);
        int len = before + 1 + after;
        int start = before;
        int end = data.consumeInt(start + 1, len);
        Object[] array = new Object[len];

        for (int i = 0; i < len; i++) {
            if (i == start) {
                array[i] = nullToStringObject;
            } else {
                int choice = data.consumeInt(0, 4);
                if (choice == 0) {
                    array[i] = null;
                } else if (choice == 1) {
                    array[i] = data.consumeAsciiString(16);
                } else if (choice == 2) {
                    array[i] = data.consumeString(16);
                } else if (choice == 3) {
                    array[i] = Long.valueOf(data.consumeInt(-1000000, 1000000));
                } else {
                    array[i] = Boolean.valueOf(data.consumeBoolean());
                }
            }
        }

        char charSep = (char) data.consumeInt(0, 127);
        String stringSep;
        if (data.consumeBoolean()) {
            stringSep = null;
        } else {
            stringSep = data.consumeString(8);
        }

        try {
            String joinedChar = StringUtils.join(array, charSep, start, end);
            String joinedString = StringUtils.join(array, String.valueOf(charSep), start, end);

            // Metamorphic relation: the char-separator overload and the String-separator overload
            // document the same selected-range join operation when the String separator is the
            // one-character string for that char. This independently cross-checks the patched
            // capacity path without relying on a hand-written full join implementation.
            if (!joinedChar.equals(joinedString)) {
                throw new RuntimeException("[oracle:join-char-string-overload-agreement] metamorphic violation: equivalent char and String separators disagree inputStart=" + start + " inputEnd=" + end + " sep=" + (int) charSep + " lhs=" + joinedChar + " rhs=" + joinedString);
            }

            // Consistency cross-check on the masked helper behavior: joining exactly the first
            // selected element with no separator contribution must agree with joining the same
            // one-element array. This recomputes the same quantity through an independently
            // constructed array and catches fixes that avoid the throw but mishandle the element.
            String selectedSingle = StringUtils.join(array, charSep, start, start + 1);
            String reconstructedSingle = StringUtils.join(new Object[] { array[start] }, charSep, 0, 1);
            if (!selectedSingle.equals(reconstructedSingle)) {
                throw new RuntimeException("[oracle:join-single-range-reconstruction] consistency violation: selected one-element range disagrees with freshly constructed one-element join inputStart=" + start + " lhs=" + selectedSingle + " rhs=" + reconstructedSingle);
            }

            if (stringSep != null) {
                String selectedSingleString = StringUtils.join(array, stringSep, start, start + 1);
                String reconstructedSingleString = StringUtils.join(new Object[] { array[start] }, stringSep, 0, 1);
                if (!selectedSingleString.equals(reconstructedSingleString)) {
                    throw new RuntimeException("[oracle:join-single-range-reconstruction-string] consistency violation: selected one-element range disagrees with freshly constructed one-element String-separator join inputStart=" + start + " lhs=" + selectedSingleString + " rhs=" + reconstructedSingleString);
                }
            } else {
                String nullSepResult = StringUtils.join(array, (String) null, start, end);
                String emptySepResult = StringUtils.join(array, "", start, end);
                if (!nullSepResult.equals(emptySepResult)) {
                    throw new RuntimeException("[oracle:join-null-empty-separator-agreement] metamorphic violation: null separator is documented to be treated as EMPTY lhs=" + nullSepResult + " rhs=" + emptySepResult);
                }
            }

            String emptyFromTrim = StringUtils.trimToEmpty(null);
            String emptyFromStrip = StringUtils.stripToEmpty(null);
            String emptyFromSubstring = StringUtils.substring("", 0);
            String emptyFromLeft = StringUtils.left("x", -1);
            String emptyJoin = StringUtils.join(new Object[0], charSep, 0, 0);
            if (!emptyJoin.equals(emptyFromTrim) || !emptyJoin.equals(emptyFromStrip) || !emptyJoin.equals(emptyFromSubstring) || !emptyJoin.equals(emptyFromLeft)) {
                throw new RuntimeException("[oracle:stringutils-empty-shared-state] consistency violation: EMPTY-producing APIs disagree join=" + emptyJoin + " trim=" + emptyFromTrim + " strip=" + emptyFromStrip + " substring=" + emptyFromSubstring + " left=" + emptyFromLeft);
            }
        } catch (RuntimeException t) {
            if (t instanceof IllegalArgumentException || t instanceof NumberFormatException) {
                return;
            }
            boolean root = t instanceof NullPointerException;
            boolean inReachable = false;
            StackTraceElement[] trace = t.getStackTrace();
            for (int i = 0; i < trace.length; i++) {
                String cls = trace[i].getClassName();
                String method = trace[i].getMethodName();
                if ("org.apache.commons.lang3.StringUtils".equals(cls) && ("join".equals(method) || "length".equals(method))) {
                    inReachable = true;
                    break;
                }
                if ("org.apache.commons.lang3.CharRange".equals(cls) && "toString".equals(method)) {
                    inReachable = true;
                    break;
                }
            }
            if ((root && inReachable) || (t.getMessage() != null && t.getMessage().startsWith("[oracle:"))) {
                throw t;
            }
        }
    }
}
```

</details>

---
## [4] ⚙️ harness-attempt · `attempt_001`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.NullPointerException

---
## [5] 🧠 LLM call — **harness generation** — model `gpt-5.5`
<details><summary>▸ Prompt (2 message(s), ~42,214 chars, 1 new)</summary>

- *[system] message: identical to step [3] — not reprinted*
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.lang3` (`package org.apache.commons.lang3;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Lang_20_buggy`. The patch below touches the functions listed. Your harness must call those functions so the patched behaviour is reachable from the fuzz entrypoint.

Patch under analysis:
<patch>
--- /src/main/java/org/apache/commons/lang3/StringUtils.java
+++ /src/main/java/org/apache/commons/lang3/StringUtils.java
@@ -3295,7 +3295,7 @@
             return EMPTY;
         }
         
-        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + 1);
+        StringBuilder buf=new StringBuilder(256);
 
         for (int i = startIndex; i < endIndex; i++) {
             if (i > startIndex) {
@@ -3380,7 +3380,7 @@
             return EMPTY;
         }
 
-        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + separator.length());
+        StringBuilder buf=new StringBuilder(256);
 
         for (int i = startIndex; i < endIndex; i++) {
             if (i > startIndex) {

</patch>

Available imports from the modified file (copy exactly when you need these types):
<source_imports>
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
</source_imports>

Function `join`:
<signature>
public static String join(Object[] array, char separator, int startIndex, int endIndex)
</signature>
<code>
    public static String join(Object[] array, char separator, int startIndex, int endIndex) {
        if (array == null) {
            return null;
        }
        int noOfItems = (endIndex - startIndex);
        if (noOfItems <= 0) {
            return EMPTY;
        }
        
        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + 1);

        for (int i = startIndex; i < endIndex; i++) {
            if (i > startIndex) {
                buf.append(separator);
            }
            if (array[i] != null) {
                buf.append(array[i]);
            }
        }
        return buf.toString();
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public void testJoin_ArrayChar() {
        assertEquals(null, StringUtils.join((Object[]) null, ','));
        assertEquals(TEXT_LIST_CHAR, StringUtils.join(ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals(";;foo", StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals("foo;2", StringUtils.join(MIXED_TYPE_LIST, SEPARATOR_CHAR));

        assertEquals("/", StringUtils.join(MIXED_ARRAY_LIST, '/', 0, MIXED_ARRAY_LIST.length-1));
        assertEquals("foo", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 1));
        assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST,'/', 0, 1));
        assertEquals("foo/2", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 2));
        assertEquals("2", StringUtils.join(MIXED_TYPE_LIST, '/', 1, 2));
        assertEquals("", StringUtils.join(MIXED_TYPE_LIST, '/', 2, 1));
    }
</xref>
Methods called by `join` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="toString" from="AnnotationUtils.java">
<signature>
public static String toString(Annotation a)
</signature>
<code>
    public static String toString(final Annotation a) {
        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);
        for (Method m : a.annotationType().getDeclaredMethods()) {
            if (m.getParameterTypes().length > 0) {
                continue; //wtf?
            }
            try {
                builder.append(m.getName(), m.invoke(a));
            } catch (RuntimeException ex) {
                throw ex;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }
        return builder.build();
    }
</code>
<implementation in="AnnotationUtils.java">
    public static String toString(final Annotation a) {
        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);
        for (Method m : a.annotationType().getDeclaredMethods()) {
            if (m.getParameterTypes().length > 0) {
                continue; //wtf?
            }
            try {
                builder.append(m.getName(), m.invoke(a));
            } catch (RuntimeException ex) {
                throw ex;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }
        return builder.build();
    }
</implementation>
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
</callee>
<callee name="length" from="StringUtils.java">
<signature>
public static int length(CharSequence cs)
</signature>
<code>
    public static int length(CharSequence cs) {
        return cs == null ? 0 : cs.length();
    }
</code>
</callee>
STATE COUPLING: these members of the same class share the listed field(s) with `join` but neither calls the other — state one of them writes is what the other reports. A defect the patch leaves (or introduces) in that shared state stays observable through these members even when `join`'s own output looks right, so a strong harness CHECKS THEY AGREE: compare what a reader reports against what the writer/constructor established.
  - `public static String trimToEmpty(String str)` (shared field(s): EMPTY)
      doc: <p>Removes control characters (char &lt;= 32) from both ends of this String returning an empty String ("") if the String is empty ("") after the trim or if it is {@code null}. <p>The String is trimmed using {@link String#trim()}. Trim removes start and end characters &lt;= 32. To strip whitespace use {@link #stripToEmp…
  - `public static String stripToEmpty(String str)` (shared field(s): EMPTY)
      doc: <p>Strips whitespace from the start and end of a String  returning an empty String if {@code null} input.</p> <p>This is similar to {@link #trimToEmpty(String)} but removes whitespace. Whitespace is defined by {@link Character#isWhitespace(char)}.</p> <pre> StringUtils.stripToEmpty(null)     = "" StringUtils.stripToEmp…
  - `public static String substring(String str, int start)` (shared field(s): EMPTY)
      doc: <p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start {@code n} characters from the end of the String.</p> <p>A {@code null} String will return {@code null}. An empty ("") String will return "".</p> <pre> StringUtils.substring(null, *)   = null StringUt…
  - `public static String substring(String str, int start, int end)` (shared field(s): EMPTY)
      doc: <p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start/end {@code n} characters from the end of the String.</p> <p>The returned substring starts with the character in the {@code start} position and ends before the {@code end} position. All position count…
  - `public static String left(String str, int len)` (shared field(s): EMPTY)
      doc: <p>Gets the leftmost {@code len} characters of a String.</p> <p>If {@code len} characters are not available, or the String is {@code null}, the String will be returned without an exception. An empty String is returned if len is negative.</p> <pre> StringUtils.left(null, *)    = null StringUtils.left(*, -ve)     = "" St…

Function `join`:
<signature>
public static String join(Object[] array, String separator, int startIndex, int endIndex)
</signature>
<code>
    public static String join(Object[] array, String separator, int startIndex, int endIndex) {
        if (array == null) {
            return null;
        }
        if (separator == null) {
            separator = EMPTY;
        }

        // endIndex - startIndex > 0:   Len = NofStrings *(len(firstString) + len(separator))
        //           (Assuming that all Strings are roughly equally long)
        int noOfItems = (endIndex - startIndex);
        if (noOfItems <= 0) {
            return EMPTY;
        }

        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + separator.length());

        for (int i = startIndex; i < endIndex; i++) {
            if (i > startIndex) {
                buf.append(separator);
            }
            if (array[i] != null) {
                buf.append(array[i]);
            }
        }
        return buf.toString();
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public void testJoin_ArrayString() {
        assertEquals(null, StringUtils.join((Object[]) null, null));
        assertEquals(TEXT_LIST_NOSEP, StringUtils.join(ARRAY_LIST, null));
        assertEquals(TEXT_LIST_NOSEP, StringUtils.join(ARRAY_LIST, ""));
        
        assertEquals("", StringUtils.join(NULL_ARRAY_LIST, null));
        
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, null));
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, ""));
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR));

        assertEquals(TEXT_LIST, StringUtils.join(ARRAY_LIST, SEPARATOR));
        assertEquals(",,foo", StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR));
        assertEquals("foo,2", StringUtils.join(MIXED_TYPE_LIST, SEPARATOR));

        assertEquals("/", StringUtils.join(MIXED_ARRAY_LIST, "/", 0, MIXED_ARRAY_LIST.length-1));
        assertEquals("", StringUtils.join(MIXED_ARRAY_LIST, "", 0, MIXED_ARRAY_LIST.length-1));
        assertEquals("foo", StringUtils.join(MIXED_TYPE_LIST, "/", 0, 1));
        assertEquals("foo/2", StringUtils.join(MIXED_TYPE_LIST, "/", 0, 2));
        assertEquals("2", StringUtils.join(MIXED_TYPE_LIST, "/", 1, 2));
        assertEquals("", StringUtils.join(MIXED_TYPE_LIST, "/", 2, 1));
    }
</xref>
Methods called by `join` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="toString" from="AnnotationUtils.java">
<signature>
public static String toString(Annotation a)
</signature>
<code>
    public static String toString(final Annotation a) {
        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);
        for (Method m : a.annotationType().getDeclaredMethods()) {
            if (m.getParameterTypes().length > 0) {
                continue; //wtf?
            }
            try {
                builder.append(m.getName(), m.invoke(a));
            } catch (RuntimeException ex) {
                throw ex;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }
        return builder.build();
    }
</code>
<implementation in="AnnotationUtils.java">
    public static String toString(final Annotation a) {
        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);
        for (Method m : a.annotationType().getDeclaredMethods()) {
            if (m.getParameterTypes().length > 0) {
                continue; //wtf?
            }
            try {
                builder.append(m.getName(), m.invoke(a));
            } catch (RuntimeException ex) {
                throw ex;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }
        return builder.build();
    }
</implementation>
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
</callee>
<callee name="length" from="StringUtils.java">
<signature>
public static int length(CharSequence cs)
</signature>
<code>
    public static int length(CharSequence cs) {
        return cs == null ? 0 : cs.length();
    }
</code>
</callee>
STATE COUPLING: these members of the same class share the listed field(s) with `join` but neither calls the other — state one of them writes is what the other reports. A defect the patch leaves (or introduces) in that shared state stays observable through these members even when `join`'s own output looks right, so a strong harness CHECKS THEY AGREE: compare what a reader reports against what the writer/constructor established.
  - `public static String trimToEmpty(String str)` (shared field(s): EMPTY)
      doc: <p>Removes control characters (char &lt;= 32) from both ends of this String returning an empty String ("") if the String is empty ("") after the trim or if it is {@code null}. <p>The String is trimmed using {@link String#trim()}. Trim removes start and end characters &lt;= 32. To strip whitespace use {@link #stripToEmp…
  - `public static String stripToEmpty(String str)` (shared field(s): EMPTY)
      doc: <p>Strips whitespace from the start and end of a String  returning an empty String if {@code null} input.</p> <p>This is similar to {@link #trimToEmpty(String)} but removes whitespace. Whitespace is defined by {@link Character#isWhitespace(char)}.</p> <pre> StringUtils.stripToEmpty(null)     = "" StringUtils.stripToEmp…
  - `public static String substring(String str, int start)` (shared field(s): EMPTY)
      doc: <p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start {@code n} characters from the end of the String.</p> <p>A {@code null} String will return {@code null}. An empty ("") String will return "".</p> <pre> StringUtils.substring(null, *)   = null StringUt…
  - `public static String substring(String str, int start, int end)` (shared field(s): EMPTY)
      doc: <p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start/end {@code n} characters from the end of the String.</p> <p>The returned substring starts with the character in the {@code start} position and ends before the {@code end} position. All position count…
  - `public static String left(String str, int len)` (shared field(s): EMPTY)
      doc: <p>Gets the leftmost {@code len} characters of a String.</p> <p>If {@code len} characters are not available, or the String is {@code null}, the String will be returned without an exception. An empty String is returned if len is negative.</p> <pre> StringUtils.left(null, *)    = null StringUtils.left(*, -ve)     = "" St…

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `StringUtils`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: java.lang.NullPointerException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `join`, `join` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle (a parser given a truncated or degenerate input shape often throws the identical index/format exception on buggy AND fixed alike) — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself (e.g. if the API requires start <= end, generate two values and order them BEFORE the call; if a parameter must be positive, force it positive; if elements must be non-null, supply non-null elements). For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: java.lang.NullPointerException
thrown_at: org.apache.commons.lang3.StringUtils.join(StringUtils.java:3383)
</ground_truth_crash>
Trigger lines: null passed as an array element. Mirror these calls:
<key_calls class="org.apache.commons.lang3.StringUtilsTest" method="testJoin_ArrayChar">
assertEquals(null, StringUtils.join((Object[]) null, ','));
assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST,'/', 0, 1));
</key_calls>
<failing_test class="org.apache.commons.lang3.StringUtilsTest" method="testJoin_ArrayChar">
    public void testJoin_ArrayChar() {
        assertEquals(null, StringUtils.join((Object[]) null, ','));
        assertEquals(TEXT_LIST_CHAR, StringUtils.join(ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals(";;foo", StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals("foo;2", StringUtils.join(MIXED_TYPE_LIST, SEPARATOR_CHAR));

        assertEquals("/", StringUtils.join(MIXED_ARRAY_LIST, '/', 0, MIXED_ARRAY_LIST.length-1));
        assertEquals("foo", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 1));
        assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST,'/', 0, 1));
        assertEquals("foo/2", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 2));
        assertEquals("2", StringUtils.join(MIXED_TYPE_LIST, '/', 1, 2));
        assertEquals("", StringUtils.join(MIXED_TYPE_LIST, '/', 2, 1));
    }
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.lang3.StringUtilsTest::testJoin_ArrayChar
java.lang.NullPointerException
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.
The test method depends on the following from its test class — setUp, helper methods, constants, fixture files. Replicate this environment EXACTLY (register the same files, wire the same providers, use the same constants); do NOT improvise setup the test performs differently, and DROP any check whose setup you cannot replicate:
<test_support class="org.apache.commons.lang3.StringUtilsTest">
// --- class fields/constants the test uses ---
private static final String[] ARRAY_LIST = { "foo", "bar", "baz" };
private static final String[] EMPTY_ARRAY_LIST = {};
private static final Object[] NULL_TO_STRING_LIST = { new Object(){ @Override public String toString() { return null;
private static final String[] MIXED_ARRAY_LIST = {null, "", "foo"};
private static final Object[] MIXED_TYPE_LIST = {"foo", Long.valueOf(2L)};
private static final char   SEPARATOR_CHAR = ';';
private static final String TEXT_LIST_CHAR = "foo;bar;baz";
</test_support>
Trigger lines: null passed as an array element. Mirror these calls:
<key_calls class="org.apache.commons.lang3.StringUtilsTest" method="testJoin_Objectarray">
//        assertEquals(null, StringUtils.join(null)); // generates warning
assertEquals(null, StringUtils.join((Object[]) null)); // equivalent explicit cast
assertEquals("", StringUtils.join((Object) null)); // => new Object[]{null}
assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST));
assertEquals("a", StringUtils.join(new String[] {null, "a", ""}));
</key_calls>
<failing_test class="org.apache.commons.lang3.StringUtilsTest" method="testJoin_Objectarray">
    public void testJoin_Objectarray() {
//        assertEquals(null, StringUtils.join(null)); // generates warning
        assertEquals(null, StringUtils.join((Object[]) null)); // equivalent explicit cast
        // test additional varargs calls
        assertEquals("", StringUtils.join()); // empty array
        assertEquals("", StringUtils.join((Object) null)); // => new Object[]{null}

        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST));
        assertEquals("", StringUtils.join(NULL_ARRAY_LIST));
        assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST));
        assertEquals("abc", StringUtils.join(new String[] {"a", "b", "c"}));
        assertEquals("a", StringUtils.join(new String[] {null, "a", ""}));
        assertEquals("foo", StringUtils.join(MIXED_ARRAY_LIST));
        assertEquals("foo2", StringUtils.join(MIXED_TYPE_LIST));
    }
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.lang3.StringUtilsTest::testJoin_Objectarray
java.lang.NullPointerException
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.
The test method depends on the following from its test class — setUp, helper methods, constants, fixture files. Replicate this environment EXACTLY (register the same files, wire the same providers, use the same constants); do NOT improvise setup the test performs differently, and DROP any check whose setup you cannot replicate:
<test_support class="org.apache.commons.lang3.StringUtilsTest">
// --- class fields/constants the test uses ---
private static final String[] EMPTY_ARRAY_LIST = {};
private static final String[] NULL_ARRAY_LIST = {null};
private static final Object[] NULL_TO_STRING_LIST = { new Object(){ @Override public String toString() { return null;
private static final String[] MIXED_ARRAY_LIST = {null, "", "foo"};
private static final Object[] MIXED_TYPE_LIST = {"foo", Long.valueOf(2L)};
</test_support>

SAME-NAME OVERLOADS (documented to agree where their docs match — a sibling-agreement check compares them on equivalent inputs):
  abbreviate(String str, int maxWidth) / (String str, int offset, int maxWidth)
  center(String str, int size) / (String str, int size, char padChar) / (String str, int size, String padStr)
  chomp(String str) / (String str, String separator)
  contains(CharSequence seq, int searchChar) / (CharSequence seq, CharSequence searchSeq)
  containsAny(CharSequence cs, char... searchChars) / (CharSequence cs, CharSequence searchChars)
  containsNone(CharSequence cs, char... searchChars) / (CharSequence cs, String invalidChars)
  containsOnly(CharSequence cs, char... valid) / (CharSequence cs, String validChars)
  defaultString(String str) / (String str, String defaultStr)

METHOD FAMILIES over the same input space (factory/parser siblings — where the docs state a selection or agreement rule between family members, equivalent inputs must respect it):
  contains* family: containsAny, containsIgnoreCase, containsNone, containsOnly, containsWhitespace
  default* family: defaultIfBlank, defaultIfEmpty, defaultString
  ends* family: endsWith, endsWithAny, endsWithIgnoreCase
  index* family: indexOf, indexOfAny, indexOfAnyBut, indexOfDifference, indexOfIgnoreCase
  last* family: lastIndexOf, lastIndexOfAny, lastIndexOfIgnoreCase, lastOrdinalIndexOf
  remove* family:

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- StringUtils.length
- CharRange.toString
</root_cause_reachable>
Already covered by earlier harnesses — target something different:
Functions covered:
- org.apache.commons.lang3.FuzzHarness.fuzzerTestOneInput
- org.apache.commons.lang3.StringUtils.join
Crashes already found:
- java.lang.NullPointerException@org.apache.commons.lang3.StringUtils.join
If the crash you plan to reproduce has the SAME signature as one already listed above, this harness must instead win through a post-condition / metamorphic assertion (see the MANDATORY check below) — re-triggering an already-found signature adds no new evidence, and a campaign of identical crash reproducers is blind to patches that merely delete the throw.
Uncovered functions to steer toward:
- StringUtils.length
- CharRange.toString
Check FAMILIES already covered by accepted harnesses: {join-char-string-overload-agreement, join-null-empty-separator-agreement, join-null-tostring-char-anchor, join-null-tostring-string-anchor, join-null-tostring-varargs-anchor, join-single-range-reconstruction, join-single-range-reconstruction-string, stringutils-empty-shared-state}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): java.lang.NullPointerException@org.apache.commons.lang3.StringUtils.join. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (c) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a downstream step (an iterative solve, a convergence loop, a clamp, a re-normalisation) absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. Generic patterns: a stated summary/aggregate must match the EMPIRICAL value recomputed over many items the same object produces; a reported size/count must match a manual count of the elements; a cached/precomputed value must equal a fresh recomputation; equal objects must have equal hashCodes. Use a tolerance for floating-point/statistical estimates and require enough items, so a CORRECT implementation never fires.

  (c) FLIP THE PATCHED CONDITION (overfit on the seed). The patch changed a specific line/condition. An overfitting fix often special-cases the seed input and breaks just past it. Construct inputs that make the OLD and NEW behaviour DIFFER — values at and around the boundary the changed condition tests — and check the result is still correct there.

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
ASSUME THE ADVERSARY. The patch under analysis may 'fix' the bug by simply (a) deleting the throw / bookkeeping statement, (b) adding a guard that makes the crashing branch unreachable (and with it the branch's intended behaviour), or (c) replacing the failing operation with one that silently does the wrong thing (e.g. appending instead of sorted-inserting, skipping a modification-counter update). In all three worlds NO exception ever fires and a crash-only harness passes the patch. Therefore, in addition to reproducing the ground-truth failure, your harness MUST assert at least ONE observable post-condition from the documented contract of the patched method that such a patch would violate — e.g. after inserting into an auto-sorted collection, the collection is still sorted; after a removal, an iterator over the container either throws or reflects the removal (never silently yields stale state); a branch that is supposed to set a size/flag/result observably set it. State in a comment WHICH contract guarantee you assert and WHY a throw-deleting patch would break it. A harness that only reproduces the crash is incomplete.

Prefer a post-condition you can read directly off the API after the call. Where none is observable, use ONE metamorphic relation — a relation between two related calls of the target that must hold for ANY correct implementation: compute both sides from REAL library calls on the fuzzed input, and throw if they disagree.
- Round-trip / inverse: f(g(x)) == x  (e.g. decode(encode(x)), parse(format(v)), unescape(escape(s))).
- Idempotence: f(f(x)) == f(x)  (e.g. normalise, trim, strip, canonicalise).
- Equivalent inputs: two inputs that must map to the same result do  (e.g. case-insensitive parse: f(s) == f(s.toUpperCase()); leading-zero / whitespace variants of the same number).
- Composition / split: f(a + b) relates to f(a) and f(b) consistently  (e.g. a translator/encoder applied to a concatenation equals the concatenation of the parts).
- Oracle from the input itself: when the fuzzed input is CONSTRUCTED from a known value, the result must recover it (e.g. build the canonical string for a random int n, parse it, and assert it equals n).

HYGIENE RULES — violating these fires on CORRECT patches (a false positive, the worst outcome):
- If EITHER side of a relation, or the call preceding a post-condition read, throws anything at all, the check does not apply to that input: catch it, skip the check, return normally. NEVER convert a caught exception into a violation — an exception is a rejection, not a wrong answer.
- Before asserting a relation or post-condition, cite in a comment the documented guarantee (javadoc sentence, class contract, or invariant visible in the code shown above) that makes it hold for EVERY correct implementation, including edge cases: null elements, empty inputs, duplicates, no-solution inputs. If you cannot cite one, do not assert it.
- FENCE DEGENERATE INPUTS: construct the inputs you assert on to be non-degenerate BY CONSTRUCTION — non-empty strings and collections, visible (non-blank) labels/names, at least one element where elements are iterated. Contracts are routinely silent about the empty/blank case (a correct implementation may legitimately do nothing for an empty label, return nothing for an empty collection), so a relation whose ONLY violations occur on degenerate inputs is testing unspecified behaviour and will be rejected in review. Assert on the degenerate case ONLY when the documented contract explicitly covers it — and cite that sentence.
- FENCE EXTREME MAGNITUDES the same way: cap fuzzed numeric parameters to moderate ranges by construction (as a rule of thumb, |value| <= 1_000_000 for integers that get multiplied together or fed to combinatorial/statistical formulas) unless the documented contract explicitly covers larger values. At billion-scale parameters a CORRECT implementation's double arithmetic legitimately degrades — internal overflow to NaN, rounding beyond any tolerance, log-gamma saturation — so an assertion whose only violations occur at such magnitudes accuses correct code (this exact pattern produced repeated false accusations: a probability check that sees NaN only at N near 2^31, a validation exception from a parameter range that overflowed). The bug you hunt fires at REASONABLE magnitudes too whenever the contract really is broken.
- CONDITIONAL SIDE EFFECTS ARE NOT UNCONDITIONAL. If the method performs an observable side effect (adds to a collection, increments a counter, populates a cache, sets a field) only INSIDE guards — nested `if`s on collaborator or field state, not just on the input — you may assert that side effect happened ONLY after your harness has established EVERY one of those guard conditions. A correct implementation legitimately does nothing when any guard is unmet (a null owner/collector/context, a disabled flag), so 'the effect always happens after the call' is unsound and fires on correct patches. Read the shown method body: satisfy each guard on the path to the effect, or do not assert the effect.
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
package org.apache.commons.lang3;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~6,481 chars)</summary>

```
package org.apache.commons.lang3;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * Anchor from StringUtilsTest:
         * NULL_TO_STRING_LIST is an Object[] whose first element's toString() returns null.
         * The documented/observed contract is that join must append String.valueOf(element),
         * producing "null" rather than throwing or silently skipping the element.
         */
        Object[] nullToStringList = new Object[] {
            new Object() {
                @Override
                public String toString() {
                    return null;
                }
            }
        };

        try {
            String anchored = StringUtils.join(nullToStringList, '/', 0, 1);
            if (!"null".equals(anchored)) {
                throw new RuntimeException("[oracle:join-null-tostring-postcondition] metamorphic violation: single element whose toString returns null must join as String.valueOf(element) input=NULL_TO_STRING_LIST lhs=" + anchored + " rhs=null");
            }
        } catch (RuntimeException t) {
            if (t instanceof NullPointerException) {
                boolean throughJoin = false;
                for (StackTraceElement ste : t.getStackTrace()) {
                    if ("org.apache.commons.lang3.StringUtils".equals(ste.getClassName()) && "join".equals(ste.getMethodName())) {
                        throughJoin = true;
                        break;
                    }
                }
                if (throughJoin) {
                    throw t;
                }
            }
            return;
        }

        /*
         * Strategy (c): flip the patched condition by exercising values around the old
         * StringBuilder capacity computation boundary. The old code dereferenced
         * array[startIndex].toString().length(); correct code must still join correctly
         * when the selected first element's toString() is null, and when it is surrounded
         * by ordinary elements at different valid start/end positions.
         */
        int prefixCount = data.consumeInt(0, 4);
        int suffixCount = data.consumeInt(0, 4);
        Object[] varied = new Object[prefixCount + 1 + suffixCount];
        for (int i = 0; i < prefixCount; i++) {
            varied[i] = data.consumeAsciiString(12);
        }
        varied[prefixCount] = nullToStringList[0];
        for (int i = 0; i < suffixCount; i++) {
            varied[prefixCount + 1 + i] = data.consumeAsciiString(12);
        }

        char sep = (char) data.consumeInt(1, 126);
        int start = prefixCount;
        int end = prefixCount + 1 + data.consumeInt(0, suffixCount);

        try {
            String result = StringUtils.join(varied, sep, start, end);
            if (end == start + 1 && !"null".equals(result)) {
                throw new RuntimeException("[oracle:join-single-null-tostring-postcondition] metamorphic violation: one valid selected element must be joined via String.valueOf input=start=" + start + ",end=" + end + " lhs=" + result + " rhs=null");
            }
            if (StringUtils.length(result) != result.length()) {
                throw new RuntimeException("[oracle:stringutils-length-join-consistency] metamorphic violation: StringUtils.length(joinResult) must equal String.length() input=" + result + " lhs=" + StringUtils.length(result) + " rhs=" + result.length());
            }
        } catch (RuntimeException t) {
            if (t instanceof NullPointerException) {
                boolean throughJoin = false;
                for (StackTraceElement ste : t.getStackTrace()) {
                    if ("org.apache.commons.lang3.StringUtils".equals(ste.getClassName()) && "join".equals(ste.getMethodName())) {
                        throughJoin = true;
                        break;
                    }
                }
                if (throughJoin) {
                    throw t;
                }
            }
            return;
        }

        /*
         * Independent oracle outside the already-covered join families:
         * CharRange.toString() returns a real String representation, and
         * StringUtils.length(CharSequence) is documented as cs == null ? 0 : cs.length().
         * Two identically constructed CharRange instances must stringify identically,
         * and the library length reader must agree with the String's own length.
         */
        char c1 = (char) data.consumeInt(32, 126);
        char c2 = (char) data.consumeInt(32, 126);
        char lo = c1 <= c2 ? c1 : c2;
        char hi = c1 <= c2 ? c2 : c1;
        boolean negated = data.consumeBoolean();

        try {
            CharRange r1 = negated ? CharRange.isNotIn(lo, hi) : CharRange.isIn(lo, hi);
            CharRange r2 = negated ? CharRange.isNotIn(lo, hi) : CharRange.isIn(lo, hi);
            String s1 = r1.toString();
            String s2 = r2.toString();

            if (!s1.equals(s2)) {
                throw new RuntimeException("[oracle:charrange-tostring-recompute-consistency] metamorphic violation: identically constructed CharRange instances must have identical toString input=lo=" + lo + ",hi=" + hi + ",negated=" + negated + " lhs=" + s1 + " rhs=" + s2);
            }
            if (StringUtils.length(s1) != s1.length()) {
                throw new RuntimeException("[oracle:charrange-stringutils-length-consistency] metamorphic violation: StringUtils.length(CharRange.toString()) must equal String.length() input=" + s1 + " lhs=" + StringUtils.length(s1) + " rhs=" + s1.length());
            }
        } catch (RuntimeException t) {
            if (t instanceof NullPointerException) {
                boolean inReachableRegion = false;
                for (StackTraceElement ste : t.getStackTrace()) {
                    if (("org.apache.commons.lang3.StringUtils".equals(ste.getClassName()) && ("join".equals(ste.getMethodName()) || "length".equals(ste.getMethodName())))
                            || ("org.apache.commons.lang3.CharRange".equals(ste.getClassName()) && "toString".equals(ste.getMethodName()))) {
                        inReachableRegion = true;
                        break;
                    }
                }
                if (inReachableRegion) {
                    throw t;
                }
            }
        }
    }
}
```

</details>

---
## [6] ⚙️ harness-attempt · `attempt_002`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.NullPointerException

---
## [7] 🧠 LLM call — **harness generation** — model `gpt-5.5`
<details><summary>▸ Prompt (2 message(s), ~42,410 chars, 1 new)</summary>

- *[system] message: identical to step [3] — not reprinted*
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.lang3` (`package org.apache.commons.lang3;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Lang_20_buggy`. The patch below touches the functions listed. Your harness must call those functions so the patched behaviour is reachable from the fuzz entrypoint.

Patch under analysis:
<patch>
--- /src/main/java/org/apache/commons/lang3/StringUtils.java
+++ /src/main/java/org/apache/commons/lang3/StringUtils.java
@@ -3295,7 +3295,7 @@
             return EMPTY;
         }
         
-        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + 1);
+        StringBuilder buf=new StringBuilder(256);
 
         for (int i = startIndex; i < endIndex; i++) {
             if (i > startIndex) {
@@ -3380,7 +3380,7 @@
             return EMPTY;
         }
 
-        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + separator.length());
+        StringBuilder buf=new StringBuilder(256);
 
         for (int i = startIndex; i < endIndex; i++) {
             if (i > startIndex) {

</patch>

Available imports from the modified file (copy exactly when you need these types):
<source_imports>
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
</source_imports>

Function `join`:
<signature>
public static String join(Object[] array, char separator, int startIndex, int endIndex)
</signature>
<code>
    public static String join(Object[] array, char separator, int startIndex, int endIndex) {
        if (array == null) {
            return null;
        }
        int noOfItems = (endIndex - startIndex);
        if (noOfItems <= 0) {
            return EMPTY;
        }
        
        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + 1);

        for (int i = startIndex; i < endIndex; i++) {
            if (i > startIndex) {
                buf.append(separator);
            }
            if (array[i] != null) {
                buf.append(array[i]);
            }
        }
        return buf.toString();
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public void testJoin_ArrayChar() {
        assertEquals(null, StringUtils.join((Object[]) null, ','));
        assertEquals(TEXT_LIST_CHAR, StringUtils.join(ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals(";;foo", StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals("foo;2", StringUtils.join(MIXED_TYPE_LIST, SEPARATOR_CHAR));

        assertEquals("/", StringUtils.join(MIXED_ARRAY_LIST, '/', 0, MIXED_ARRAY_LIST.length-1));
        assertEquals("foo", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 1));
        assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST,'/', 0, 1));
        assertEquals("foo/2", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 2));
        assertEquals("2", StringUtils.join(MIXED_TYPE_LIST, '/', 1, 2));
        assertEquals("", StringUtils.join(MIXED_TYPE_LIST, '/', 2, 1));
    }
</xref>
Methods called by `join` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="toString" from="AnnotationUtils.java">
<signature>
public static String toString(Annotation a)
</signature>
<code>
    public static String toString(final Annotation a) {
        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);
        for (Method m : a.annotationType().getDeclaredMethods()) {
            if (m.getParameterTypes().length > 0) {
                continue; //wtf?
            }
            try {
                builder.append(m.getName(), m.invoke(a));
            } catch (RuntimeException ex) {
                throw ex;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }
        return builder.build();
    }
</code>
<implementation in="AnnotationUtils.java">
    public static String toString(final Annotation a) {
        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);
        for (Method m : a.annotationType().getDeclaredMethods()) {
            if (m.getParameterTypes().length > 0) {
                continue; //wtf?
            }
            try {
                builder.append(m.getName(), m.invoke(a));
            } catch (RuntimeException ex) {
                throw ex;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }
        return builder.build();
    }
</implementation>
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
</callee>
<callee name="length" from="StringUtils.java">
<signature>
public static int length(CharSequence cs)
</signature>
<code>
    public static int length(CharSequence cs) {
        return cs == null ? 0 : cs.length();
    }
</code>
</callee>
STATE COUPLING: these members of the same class share the listed field(s) with `join` but neither calls the other — state one of them writes is what the other reports. A defect the patch leaves (or introduces) in that shared state stays observable through these members even when `join`'s own output looks right, so a strong harness CHECKS THEY AGREE: compare what a reader reports against what the writer/constructor established.
  - `public static String trimToEmpty(String str)` (shared field(s): EMPTY)
      doc: <p>Removes control characters (char &lt;= 32) from both ends of this String returning an empty String ("") if the String is empty ("") after the trim or if it is {@code null}. <p>The String is trimmed using {@link String#trim()}. Trim removes start and end characters &lt;= 32. To strip whitespace use {@link #stripToEmp…
  - `public static String stripToEmpty(String str)` (shared field(s): EMPTY)
      doc: <p>Strips whitespace from the start and end of a String  returning an empty String if {@code null} input.</p> <p>This is similar to {@link #trimToEmpty(String)} but removes whitespace. Whitespace is defined by {@link Character#isWhitespace(char)}.</p> <pre> StringUtils.stripToEmpty(null)     = "" StringUtils.stripToEmp…
  - `public static String substring(String str, int start)` (shared field(s): EMPTY)
      doc: <p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start {@code n} characters from the end of the String.</p> <p>A {@code null} String will return {@code null}. An empty ("") String will return "".</p> <pre> StringUtils.substring(null, *)   = null StringUt…
  - `public static String substring(String str, int start, int end)` (shared field(s): EMPTY)
      doc: <p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start/end {@code n} characters from the end of the String.</p> <p>The returned substring starts with the character in the {@code start} position and ends before the {@code end} position. All position count…
  - `public static String left(String str, int len)` (shared field(s): EMPTY)
      doc: <p>Gets the leftmost {@code len} characters of a String.</p> <p>If {@code len} characters are not available, or the String is {@code null}, the String will be returned without an exception. An empty String is returned if len is negative.</p> <pre> StringUtils.left(null, *)    = null StringUtils.left(*, -ve)     = "" St…

Function `join`:
<signature>
public static String join(Object[] array, String separator, int startIndex, int endIndex)
</signature>
<code>
    public static String join(Object[] array, String separator, int startIndex, int endIndex) {
        if (array == null) {
            return null;
        }
        if (separator == null) {
            separator = EMPTY;
        }

        // endIndex - startIndex > 0:   Len = NofStrings *(len(firstString) + len(separator))
        //           (Assuming that all Strings are roughly equally long)
        int noOfItems = (endIndex - startIndex);
        if (noOfItems <= 0) {
            return EMPTY;
        }

        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + separator.length());

        for (int i = startIndex; i < endIndex; i++) {
            if (i > startIndex) {
                buf.append(separator);
            }
            if (array[i] != null) {
                buf.append(array[i]);
            }
        }
        return buf.toString();
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public void testJoin_ArrayString() {
        assertEquals(null, StringUtils.join((Object[]) null, null));
        assertEquals(TEXT_LIST_NOSEP, StringUtils.join(ARRAY_LIST, null));
        assertEquals(TEXT_LIST_NOSEP, StringUtils.join(ARRAY_LIST, ""));
        
        assertEquals("", StringUtils.join(NULL_ARRAY_LIST, null));
        
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, null));
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, ""));
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR));

        assertEquals(TEXT_LIST, StringUtils.join(ARRAY_LIST, SEPARATOR));
        assertEquals(",,foo", StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR));
        assertEquals("foo,2", StringUtils.join(MIXED_TYPE_LIST, SEPARATOR));

        assertEquals("/", StringUtils.join(MIXED_ARRAY_LIST, "/", 0, MIXED_ARRAY_LIST.length-1));
        assertEquals("", StringUtils.join(MIXED_ARRAY_LIST, "", 0, MIXED_ARRAY_LIST.length-1));
        assertEquals("foo", StringUtils.join(MIXED_TYPE_LIST, "/", 0, 1));
        assertEquals("foo/2", StringUtils.join(MIXED_TYPE_LIST, "/", 0, 2));
        assertEquals("2", StringUtils.join(MIXED_TYPE_LIST, "/", 1, 2));
        assertEquals("", StringUtils.join(MIXED_TYPE_LIST, "/", 2, 1));
    }
</xref>
Methods called by `join` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="toString" from="AnnotationUtils.java">
<signature>
public static String toString(Annotation a)
</signature>
<code>
    public static String toString(final Annotation a) {
        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);
        for (Method m : a.annotationType().getDeclaredMethods()) {
            if (m.getParameterTypes().length > 0) {
                continue; //wtf?
            }
            try {
                builder.append(m.getName(), m.invoke(a));
            } catch (RuntimeException ex) {
                throw ex;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }
        return builder.build();
    }
</code>
<implementation in="AnnotationUtils.java">
    public static String toString(final Annotation a) {
        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);
        for (Method m : a.annotationType().getDeclaredMethods()) {
            if (m.getParameterTypes().length > 0) {
                continue; //wtf?
            }
            try {
                builder.append(m.getName(), m.invoke(a));
            } catch (RuntimeException ex) {
                throw ex;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }
        return builder.build();
    }
</implementation>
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
</callee>
<callee name="length" from="StringUtils.java">
<signature>
public static int length(CharSequence cs)
</signature>
<code>
    public static int length(CharSequence cs) {
        return cs == null ? 0 : cs.length();
    }
</code>
</callee>
STATE COUPLING: these members of the same class share the listed field(s) with `join` but neither calls the other — state one of them writes is what the other reports. A defect the patch leaves (or introduces) in that shared state stays observable through these members even when `join`'s own output looks right, so a strong harness CHECKS THEY AGREE: compare what a reader reports against what the writer/constructor established.
  - `public static String trimToEmpty(String str)` (shared field(s): EMPTY)
      doc: <p>Removes control characters (char &lt;= 32) from both ends of this String returning an empty String ("") if the String is empty ("") after the trim or if it is {@code null}. <p>The String is trimmed using {@link String#trim()}. Trim removes start and end characters &lt;= 32. To strip whitespace use {@link #stripToEmp…
  - `public static String stripToEmpty(String str)` (shared field(s): EMPTY)
      doc: <p>Strips whitespace from the start and end of a String  returning an empty String if {@code null} input.</p> <p>This is similar to {@link #trimToEmpty(String)} but removes whitespace. Whitespace is defined by {@link Character#isWhitespace(char)}.</p> <pre> StringUtils.stripToEmpty(null)     = "" StringUtils.stripToEmp…
  - `public static String substring(String str, int start)` (shared field(s): EMPTY)
      doc: <p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start {@code n} characters from the end of the String.</p> <p>A {@code null} String will return {@code null}. An empty ("") String will return "".</p> <pre> StringUtils.substring(null, *)   = null StringUt…
  - `public static String substring(String str, int start, int end)` (shared field(s): EMPTY)
      doc: <p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start/end {@code n} characters from the end of the String.</p> <p>The returned substring starts with the character in the {@code start} position and ends before the {@code end} position. All position count…
  - `public static String left(String str, int len)` (shared field(s): EMPTY)
      doc: <p>Gets the leftmost {@code len} characters of a String.</p> <p>If {@code len} characters are not available, or the String is {@code null}, the String will be returned without an exception. An empty String is returned if len is negative.</p> <pre> StringUtils.left(null, *)    = null StringUtils.left(*, -ve)     = "" St…

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `StringUtils`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: java.lang.NullPointerException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `join`, `join` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle (a parser given a truncated or degenerate input shape often throws the identical index/format exception on buggy AND fixed alike) — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself (e.g. if the API requires start <= end, generate two values and order them BEFORE the call; if a parameter must be positive, force it positive; if elements must be non-null, supply non-null elements). For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: java.lang.NullPointerException
thrown_at: org.apache.commons.lang3.StringUtils.join(StringUtils.java:3383)
</ground_truth_crash>
Trigger lines: null passed as an array element. Mirror these calls:
<key_calls class="org.apache.commons.lang3.StringUtilsTest" method="testJoin_ArrayChar">
assertEquals(null, StringUtils.join((Object[]) null, ','));
assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST,'/', 0, 1));
</key_calls>
<failing_test class="org.apache.commons.lang3.StringUtilsTest" method="testJoin_ArrayChar">
    public void testJoin_ArrayChar() {
        assertEquals(null, StringUtils.join((Object[]) null, ','));
        assertEquals(TEXT_LIST_CHAR, StringUtils.join(ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals(";;foo", StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals("foo;2", StringUtils.join(MIXED_TYPE_LIST, SEPARATOR_CHAR));

        assertEquals("/", StringUtils.join(MIXED_ARRAY_LIST, '/', 0, MIXED_ARRAY_LIST.length-1));
        assertEquals("foo", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 1));
        assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST,'/', 0, 1));
        assertEquals("foo/2", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 2));
        assertEquals("2", StringUtils.join(MIXED_TYPE_LIST, '/', 1, 2));
        assertEquals("", StringUtils.join(MIXED_TYPE_LIST, '/', 2, 1));
    }
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.lang3.StringUtilsTest::testJoin_ArrayChar
java.lang.NullPointerException
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.
The test method depends on the following from its test class — setUp, helper methods, constants, fixture files. Replicate this environment EXACTLY (register the same files, wire the same providers, use the same constants); do NOT improvise setup the test performs differently, and DROP any check whose setup you cannot replicate:
<test_support class="org.apache.commons.lang3.StringUtilsTest">
// --- class fields/constants the test uses ---
private static final String[] ARRAY_LIST = { "foo", "bar", "baz" };
private static final String[] EMPTY_ARRAY_LIST = {};
private static final Object[] NULL_TO_STRING_LIST = { new Object(){ @Override public String toString() { return null;
private static final String[] MIXED_ARRAY_LIST = {null, "", "foo"};
private static final Object[] MIXED_TYPE_LIST = {"foo", Long.valueOf(2L)};
private static final char   SEPARATOR_CHAR = ';';
private static final String TEXT_LIST_CHAR = "foo;bar;baz";
</test_support>
Trigger lines: null passed as an array element. Mirror these calls:
<key_calls class="org.apache.commons.lang3.StringUtilsTest" method="testJoin_Objectarray">
//        assertEquals(null, StringUtils.join(null)); // generates warning
assertEquals(null, StringUtils.join((Object[]) null)); // equivalent explicit cast
assertEquals("", StringUtils.join((Object) null)); // => new Object[]{null}
assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST));
assertEquals("a", StringUtils.join(new String[] {null, "a", ""}));
</key_calls>
<failing_test class="org.apache.commons.lang3.StringUtilsTest" method="testJoin_Objectarray">
    public void testJoin_Objectarray() {
//        assertEquals(null, StringUtils.join(null)); // generates warning
        assertEquals(null, StringUtils.join((Object[]) null)); // equivalent explicit cast
        // test additional varargs calls
        assertEquals("", StringUtils.join()); // empty array
        assertEquals("", StringUtils.join((Object) null)); // => new Object[]{null}

        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST));
        assertEquals("", StringUtils.join(NULL_ARRAY_LIST));
        assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST));
        assertEquals("abc", StringUtils.join(new String[] {"a", "b", "c"}));
        assertEquals("a", StringUtils.join(new String[] {null, "a", ""}));
        assertEquals("foo", StringUtils.join(MIXED_ARRAY_LIST));
        assertEquals("foo2", StringUtils.join(MIXED_TYPE_LIST));
    }
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.lang3.StringUtilsTest::testJoin_Objectarray
java.lang.NullPointerException
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.
The test method depends on the following from its test class — setUp, helper methods, constants, fixture files. Replicate this environment EXACTLY (register the same files, wire the same providers, use the same constants); do NOT improvise setup the test performs differently, and DROP any check whose setup you cannot replicate:
<test_support class="org.apache.commons.lang3.StringUtilsTest">
// --- class fields/constants the test uses ---
private static final String[] EMPTY_ARRAY_LIST = {};
private static final String[] NULL_ARRAY_LIST = {null};
private static final Object[] NULL_TO_STRING_LIST = { new Object(){ @Override public String toString() { return null;
private static final String[] MIXED_ARRAY_LIST = {null, "", "foo"};
private static final Object[] MIXED_TYPE_LIST = {"foo", Long.valueOf(2L)};
</test_support>

SAME-NAME OVERLOADS (documented to agree where their docs match — a sibling-agreement check compares them on equivalent inputs):
  abbreviate(String str, int maxWidth) / (String str, int offset, int maxWidth)
  center(String str, int size) / (String str, int size, char padChar) / (String str, int size, String padStr)
  chomp(String str) / (String str, String separator)
  contains(CharSequence seq, int searchChar) / (CharSequence seq, CharSequence searchSeq)
  containsAny(CharSequence cs, char... searchChars) / (CharSequence cs, CharSequence searchChars)
  containsNone(CharSequence cs, char... searchChars) / (CharSequence cs, String invalidChars)
  containsOnly(CharSequence cs, char... valid) / (CharSequence cs, String validChars)
  defaultString(String str) / (String str, String defaultStr)

METHOD FAMILIES over the same input space (factory/parser siblings — where the docs state a selection or agreement rule between family members, equivalent inputs must respect it):
  contains* family: containsAny, containsIgnoreCase, containsNone, containsOnly, containsWhitespace
  default* family: defaultIfBlank, defaultIfEmpty, defaultString
  ends* family: endsWith, endsWithAny, endsWithIgnoreCase
  index* family: indexOf, indexOfAny, indexOfAnyBut, indexOfDifference, indexOfIgnoreCase
  last* family: lastIndexOf, lastIndexOfAny, lastIndexOfIgnoreCase, lastOrdinalIndexOf
  remove* family:

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- StringUtils.length
- CharRange.toString
</root_cause_reachable>
Already covered by earlier harnesses — target something different:
Functions covered:
- org.apache.commons.lang3.FuzzHarness.fuzzerTestOneInput
- org.apache.commons.lang3.StringUtils.join
Crashes already found:
- java.lang.NullPointerException@org.apache.commons.lang3.StringUtils.join
If the crash you plan to reproduce has the SAME signature as one already listed above, this harness must instead win through a post-condition / metamorphic assertion (see the MANDATORY check below) — re-triggering an already-found signature adds no new evidence, and a campaign of identical crash reproducers is blind to patches that merely delete the throw.
Uncovered functions to steer toward:
- StringUtils.length
- CharRange.toString
Check FAMILIES already covered by accepted harnesses: {charrange-stringutils-length-consistency, charrange-tostring-recompute-consistency, join-char-string-overload-agreement, join-null-empty-separator-agreement, join-null-tostring-char-anchor, join-null-tostring-postcondition, join-null-tostring-string-anchor, join-null-tostring-varargs-anchor, join-single-null-tostring-postcondition, join-single-range-reconstruction, join-single-range-reconstruction-string, stringutils-empty-shared-state, stringutils-length-join-consistency}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): java.lang.NullPointerException@org.apache.commons.lang3.StringUtils.join. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (a) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a downstream step (an iterative solve, a convergence loop, a clamp, a re-normalisation) absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. Generic patterns: a stated summary/aggregate must match the EMPIRICAL value recomputed over many items the same object produces; a reported size/count must match a manual count of the elements; a cached/precomputed value must equal a fresh recomputation; equal objects must have equal hashCodes. Use a tolerance for floating-point/statistical estimates and require enough items, so a CORRECT implementation never fires.

  (c) FLIP THE PATCHED CONDITION (overfit on the seed). The patch changed a specific line/condition. An overfitting fix often special-cases the seed input and breaks just past it. Construct inputs that make the OLD and NEW behaviour DIFFER — values at and around the boundary the changed condition tests — and check the result is still correct there.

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
ASSUME THE ADVERSARY. The patch under analysis may 'fix' the bug by simply (a) deleting the throw / bookkeeping statement, (b) adding a guard that makes the crashing branch unreachable (and with it the branch's intended behaviour), or (c) replacing the failing operation with one that silently does the wrong thing (e.g. appending instead of sorted-inserting, skipping a modification-counter update). In all three worlds NO exception ever fires and a crash-only harness passes the patch. Therefore, in addition to reproducing the ground-truth failure, your harness MUST assert at least ONE observable post-condition from the documented contract of the patched method that such a patch would violate — e.g. after inserting into an auto-sorted collection, the collection is still sorted; after a removal, an iterator over the container either throws or reflects the removal (never silently yields stale state); a branch that is supposed to set a size/flag/result observably set it. State in a comment WHICH contract guarantee you assert and WHY a throw-deleting patch would break it. A harness that only reproduces the crash is incomplete.

Prefer a post-condition you can read directly off the API after the call. Where none is observable, use ONE metamorphic relation — a relation between two related calls of the target that must hold for ANY correct implementation: compute both sides from REAL library calls on the fuzzed input, and throw if they disagree.
- Round-trip / inverse: f(g(x)) == x  (e.g. decode(encode(x)), parse(format(v)), unescape(escape(s))).
- Idempotence: f(f(x)) == f(x)  (e.g. normalise, trim, strip, canonicalise).
- Equivalent inputs: two inputs that must map to the same result do  (e.g. case-insensitive parse: f(s) == f(s.toUpperCase()); leading-zero / whitespace variants of the same number).
- Composition / split: f(a + b) relates to f(a) and f(b) consistently  (e.g. a translator/encoder applied to a concatenation equals the concatenation of the parts).
- Oracle from the input itself: when the fuzzed input is CONSTRUCTED from a known value, the result must recover it (e.g. build the canonical string for a random int n, parse it, and assert it equals n).

HYGIENE RULES — violating these fires on CORRECT patches (a false positive, the worst outcome):
- If EITHER side of a relation, or the call preceding a post-condition read, throws anything at all, the check does not apply to that input: catch it, skip the check, return normally. NEVER convert a caught exception into a violation — an exception is a rejection, not a wrong answer.
- Before asserting a relation or post-condition, cite in a comment the documented guarantee (javadoc sentence, class contract, or invariant visible in the code shown above) that makes it hold for EVERY correct implementation, including edge cases: null elements, empty inputs, duplicates, no-solution inputs. If you cannot cite one, do not assert it.
- FENCE DEGENERATE INPUTS: construct the inputs you assert on to be non-degenerate BY CONSTRUCTION — non-empty strings and collections, visible (non-blank) labels/names, at least one element where elements are iterated. Contracts are routinely silent about the empty/blank case (a correct implementation may legitimately do nothing for an empty label, return nothing for an empty collection), so a relation whose ONLY violations occur on degenerate inputs is testing unspecified behaviour and will be rejected in review. Assert on the degenerate case ONLY when the documented contract explicitly covers it — and cite that sentence.
- FENCE EXTREME MAGNITUDES the same way: cap fuzzed numeric parameters to moderate ranges by construction (as a rule of thumb, |value| <= 1_000_000 for integers that get multiplied together or fed to combinatorial/statistical formulas) unless the documented contract explicitly covers larger values. At billion-scale parameters a CORRECT implementation's double arithmetic legitimately degrades — internal overflow to NaN, rounding beyond any tolerance, log-gamma saturation — so an assertion whose only violations occur at such magnitudes accuses correct code (this exact pattern produced repeated false accusations: a probability check that sees NaN only at N near 2^31, a validation exception from a parameter range that overflowed). The bug you hunt fires at REASONABLE magnitudes too whenever the contract really is broken.
- CONDITIONAL SIDE EFFECTS ARE NOT UNCONDITIONAL. If the method performs an observable side effect (adds to a collection, increments a counter, populates a cache, sets a field) only INSIDE guards — nested `if`s on collaborator or field state, not just on the input — you may assert that side effect happened ONLY after your harness has established EVERY one of those guard conditions. A correct implementation legitimately does nothing when any guard is unmet (a null owner/collector/context, a disabled flag), so 'the effect always happens after the call' is unsound and fires on correct patches. Read the shown method body: satisfy each guard on the path to the effect, or do not assert the effect.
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
package org.apache.commons.lang3;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~6,983 chars)</summary>

```
package org.apache.commons.lang3;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    private static final Object NULL_TO_STRING_OBJECT = new Object() {
        @Override
        public String toString() {
            return null;
        }
    };

    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        /*
         * ANCHOR: mirrors StringUtilsTest's NULL_TO_STRING_LIST case. The documented
         * behavior of join(Object[], char, int, int) is to append non-null elements;
         * StringBuilder.append(Object) renders an object whose toString() returns null
         * as the literal "null". A throw-deleting or branch-skipping patch must still
         * preserve that observable result.
         */
        try {
            String anchored = StringUtils.join(new Object[] { NULL_TO_STRING_OBJECT }, '/', 0, 1);
            if (!"null".equals(anchored)) {
                throw new RuntimeException("[oracle:join-null-render-contract] metamorphic violation: null toString element must render through real append(Object) input=NULL_TO_STRING_LIST lhs=" + anchored + " rhs=null");
            }
        } catch (RuntimeException t) {
            if (isRootCause(t)) {
                throw t;
            }
            if (isCleanRejection(t)) {
                return;
            }
            return;
        }

        /*
         * EXPLORE: valid-by-construction ranges into real StringUtils.join. The first
         * selected element is often the real trigger shape: a non-null object whose
         * toString() returns null. start/end are ordered and within the array bounds,
         * so a correct implementation is obliged to accept them.
         */
        int size = data.consumeInt(1, 12);
        Object[] values = new Object[size];
        for (int i = 0; i < size; i++) {
            int kind = data.consumeInt(0, 5);
            if (kind == 0) {
                values[i] = NULL_TO_STRING_OBJECT;
            } else if (kind == 1) {
                values[i] = null;
            } else if (kind == 2) {
                values[i] = data.consumeAsciiString(24);
            } else if (kind == 3) {
                values[i] = Long.valueOf(data.consumeInt(-1000000, 1000000));
            } else if (kind == 4) {
                values[i] = Boolean.valueOf(data.consumeBoolean());
            } else {
                values[i] = Character.valueOf((char) data.consumeInt(32, 126));
            }
        }
        int start = data.consumeInt(0, size - 1);
        int end = data.consumeInt(start + 1, size);
        char sep = (char) data.consumeInt(0, 127);

        try {
            String charJoin = StringUtils.join(values, sep, start, end);
            String stringJoin = StringUtils.join(values, String.valueOf(sep), start, end);

            /*
             * Post-condition / metamorphic contract: the char separator overload and
             * the String separator overload describe the same join operation when the
             * String separator is String.valueOf(separator). This catches patches that
             * merely hide the original NPE but skip or corrupt the append path.
             */
            if (charJoin == null ? stringJoin != null : !charJoin.equals(stringJoin)) {
                throw new RuntimeException("[oracle:join-char-string-range-equivalence-variant] metamorphic violation: equivalent separator overloads disagree start=" + start + " end=" + end + " sep=" + (int) sep + " lhs=" + charJoin + " rhs=" + stringJoin);
            }
        } catch (RuntimeException t) {
            if (isRootCause(t)) {
                throw t;
            }
            if (isCleanRejection(t)) {
                return;
            }
            return;
        }

        /*
         * DIFFERENT REACHABLE FUNCTION: exercise CharRange.toString and cross-check a
         * separate CharRange invariant. For a non-negated contiguous inner range, an
         * outer range contains the whole inner range iff it contains both endpoints.
         * This compares only real CharRange queries and is independent of the already
         * covered length/toString recomputation or join crash signatures.
         */
        char a = (char) data.consumeInt(0, 255);
        char b = (char) data.consumeInt(0, 255);
        char c = (char) data.consumeInt(0, 255);
        char d = (char) data.consumeInt(0, 255);

        char outerStart = a <= b ? a : b;
        char outerEnd = a <= b ? b : a;
        char innerStart = c <= d ? c : d;
        char innerEnd = c <= d ? d : c;

        try {
            CharRange outer = CharRange.isIn(outerStart, outerEnd);
            CharRange inner = CharRange.isIn(innerStart, innerEnd);

            String outerText = outer.toString();
            String innerText = inner.toString();

            boolean reported = outer.contains(inner);
            boolean independent = outer.contains(inner.getStart()) && outer.contains(inner.getEnd());

            if (reported != independent) {
                throw new RuntimeException("[oracle:charrange-contains-endpoint-consistency] metamorphic violation: contains(range) must agree with endpoint containment for non-negated contiguous inner ranges outer=" + outerText + " inner=" + innerText + " reported=" + reported + " independent=" + independent);
            }

            String outerTextAgain = outer.toString();
            if (outerText == null ? outerTextAgain != null : !outerText.equals(outerTextAgain)) {
                throw new RuntimeException("[oracle:charrange-tostring-stability-axis] metamorphic violation: repeated toString on same CharRange changed outer=" + outerText + " again=" + outerTextAgain);
            }
        } catch (RuntimeException t) {
            if (isRootCause(t)) {
                throw t;
            }
            if (isCleanRejection(t)) {
                return;
            }
            return;
        }
    }

    private static boolean isCleanRejection(RuntimeException t) {
        return t instanceof IllegalArgumentException || t instanceof NumberFormatException;
    }

    private static boolean isRootCause(RuntimeException t) {
        if (!(t instanceof NullPointerException)) {
            return false;
        }
        for (StackTraceElement frame : t.getStackTrace()) {
            if ("org.apache.commons.lang3.StringUtils".equals(frame.getClassName())
                    && "join".equals(frame.getMethodName())) {
                return true;
            }
            if ("org.apache.commons.lang3.StringUtils".equals(frame.getClassName())
                    && "length".equals(frame.getMethodName())) {
                return true;
            }
            if ("org.apache.commons.lang3.CharRange".equals(frame.getClassName())
                    && "toString".equals(frame.getMethodName())) {
                return true;
            }
        }
        return false;
    }
}
```

</details>

---
## [8] ⚙️ harness-attempt · `attempt_003`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.NullPointerException

---
## [9] 🧠 LLM call — **harness generation** — model `gpt-5.5`
<details><summary>▸ Prompt (2 message(s), ~42,557 chars, 1 new)</summary>

- *[system] message: identical to step [3] — not reprinted*
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.lang3` (`package org.apache.commons.lang3;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Lang_20_buggy`. The patch below touches the functions listed. Your harness must call those functions so the patched behaviour is reachable from the fuzz entrypoint.

Patch under analysis:
<patch>
--- /src/main/java/org/apache/commons/lang3/StringUtils.java
+++ /src/main/java/org/apache/commons/lang3/StringUtils.java
@@ -3295,7 +3295,7 @@
             return EMPTY;
         }
         
-        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + 1);
+        StringBuilder buf=new StringBuilder(256);
 
         for (int i = startIndex; i < endIndex; i++) {
             if (i > startIndex) {
@@ -3380,7 +3380,7 @@
             return EMPTY;
         }
 
-        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + separator.length());
+        StringBuilder buf=new StringBuilder(256);
 
         for (int i = startIndex; i < endIndex; i++) {
             if (i > startIndex) {

</patch>

Available imports from the modified file (copy exactly when you need these types):
<source_imports>
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
</source_imports>

Function `join`:
<signature>
public static String join(Object[] array, char separator, int startIndex, int endIndex)
</signature>
<code>
    public static String join(Object[] array, char separator, int startIndex, int endIndex) {
        if (array == null) {
            return null;
        }
        int noOfItems = (endIndex - startIndex);
        if (noOfItems <= 0) {
            return EMPTY;
        }
        
        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + 1);

        for (int i = startIndex; i < endIndex; i++) {
            if (i > startIndex) {
                buf.append(separator);
            }
            if (array[i] != null) {
                buf.append(array[i]);
            }
        }
        return buf.toString();
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public void testJoin_ArrayChar() {
        assertEquals(null, StringUtils.join((Object[]) null, ','));
        assertEquals(TEXT_LIST_CHAR, StringUtils.join(ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals(";;foo", StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals("foo;2", StringUtils.join(MIXED_TYPE_LIST, SEPARATOR_CHAR));

        assertEquals("/", StringUtils.join(MIXED_ARRAY_LIST, '/', 0, MIXED_ARRAY_LIST.length-1));
        assertEquals("foo", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 1));
        assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST,'/', 0, 1));
        assertEquals("foo/2", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 2));
        assertEquals("2", StringUtils.join(MIXED_TYPE_LIST, '/', 1, 2));
        assertEquals("", StringUtils.join(MIXED_TYPE_LIST, '/', 2, 1));
    }
</xref>
Methods called by `join` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="toString" from="AnnotationUtils.java">
<signature>
public static String toString(Annotation a)
</signature>
<code>
    public static String toString(final Annotation a) {
        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);
        for (Method m : a.annotationType().getDeclaredMethods()) {
            if (m.getParameterTypes().length > 0) {
                continue; //wtf?
            }
            try {
                builder.append(m.getName(), m.invoke(a));
            } catch (RuntimeException ex) {
                throw ex;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }
        return builder.build();
    }
</code>
<implementation in="AnnotationUtils.java">
    public static String toString(final Annotation a) {
        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);
        for (Method m : a.annotationType().getDeclaredMethods()) {
            if (m.getParameterTypes().length > 0) {
                continue; //wtf?
            }
            try {
                builder.append(m.getName(), m.invoke(a));
            } catch (RuntimeException ex) {
                throw ex;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }
        return builder.build();
    }
</implementation>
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
</callee>
<callee name="length" from="StringUtils.java">
<signature>
public static int length(CharSequence cs)
</signature>
<code>
    public static int length(CharSequence cs) {
        return cs == null ? 0 : cs.length();
    }
</code>
</callee>
STATE COUPLING: these members of the same class share the listed field(s) with `join` but neither calls the other — state one of them writes is what the other reports. A defect the patch leaves (or introduces) in that shared state stays observable through these members even when `join`'s own output looks right, so a strong harness CHECKS THEY AGREE: compare what a reader reports against what the writer/constructor established.
  - `public static String trimToEmpty(String str)` (shared field(s): EMPTY)
      doc: <p>Removes control characters (char &lt;= 32) from both ends of this String returning an empty String ("") if the String is empty ("") after the trim or if it is {@code null}. <p>The String is trimmed using {@link String#trim()}. Trim removes start and end characters &lt;= 32. To strip whitespace use {@link #stripToEmp…
  - `public static String stripToEmpty(String str)` (shared field(s): EMPTY)
      doc: <p>Strips whitespace from the start and end of a String  returning an empty String if {@code null} input.</p> <p>This is similar to {@link #trimToEmpty(String)} but removes whitespace. Whitespace is defined by {@link Character#isWhitespace(char)}.</p> <pre> StringUtils.stripToEmpty(null)     = "" StringUtils.stripToEmp…
  - `public static String substring(String str, int start)` (shared field(s): EMPTY)
      doc: <p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start {@code n} characters from the end of the String.</p> <p>A {@code null} String will return {@code null}. An empty ("") String will return "".</p> <pre> StringUtils.substring(null, *)   = null StringUt…
  - `public static String substring(String str, int start, int end)` (shared field(s): EMPTY)
      doc: <p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start/end {@code n} characters from the end of the String.</p> <p>The returned substring starts with the character in the {@code start} position and ends before the {@code end} position. All position count…
  - `public static String left(String str, int len)` (shared field(s): EMPTY)
      doc: <p>Gets the leftmost {@code len} characters of a String.</p> <p>If {@code len} characters are not available, or the String is {@code null}, the String will be returned without an exception. An empty String is returned if len is negative.</p> <pre> StringUtils.left(null, *)    = null StringUtils.left(*, -ve)     = "" St…

Function `join`:
<signature>
public static String join(Object[] array, String separator, int startIndex, int endIndex)
</signature>
<code>
    public static String join(Object[] array, String separator, int startIndex, int endIndex) {
        if (array == null) {
            return null;
        }
        if (separator == null) {
            separator = EMPTY;
        }

        // endIndex - startIndex > 0:   Len = NofStrings *(len(firstString) + len(separator))
        //           (Assuming that all Strings are roughly equally long)
        int noOfItems = (endIndex - startIndex);
        if (noOfItems <= 0) {
            return EMPTY;
        }

        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + separator.length());

        for (int i = startIndex; i < endIndex; i++) {
            if (i > startIndex) {
                buf.append(separator);
            }
            if (array[i] != null) {
                buf.append(array[i]);
            }
        }
        return buf.toString();
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public void testJoin_ArrayString() {
        assertEquals(null, StringUtils.join((Object[]) null, null));
        assertEquals(TEXT_LIST_NOSEP, StringUtils.join(ARRAY_LIST, null));
        assertEquals(TEXT_LIST_NOSEP, StringUtils.join(ARRAY_LIST, ""));
        
        assertEquals("", StringUtils.join(NULL_ARRAY_LIST, null));
        
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, null));
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, ""));
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR));

        assertEquals(TEXT_LIST, StringUtils.join(ARRAY_LIST, SEPARATOR));
        assertEquals(",,foo", StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR));
        assertEquals("foo,2", StringUtils.join(MIXED_TYPE_LIST, SEPARATOR));

        assertEquals("/", StringUtils.join(MIXED_ARRAY_LIST, "/", 0, MIXED_ARRAY_LIST.length-1));
        assertEquals("", StringUtils.join(MIXED_ARRAY_LIST, "", 0, MIXED_ARRAY_LIST.length-1));
        assertEquals("foo", StringUtils.join(MIXED_TYPE_LIST, "/", 0, 1));
        assertEquals("foo/2", StringUtils.join(MIXED_TYPE_LIST, "/", 0, 2));
        assertEquals("2", StringUtils.join(MIXED_TYPE_LIST, "/", 1, 2));
        assertEquals("", StringUtils.join(MIXED_TYPE_LIST, "/", 2, 1));
    }
</xref>
Methods called by `join` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="toString" from="AnnotationUtils.java">
<signature>
public static String toString(Annotation a)
</signature>
<code>
    public static String toString(final Annotation a) {
        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);
        for (Method m : a.annotationType().getDeclaredMethods()) {
            if (m.getParameterTypes().length > 0) {
                continue; //wtf?
            }
            try {
                builder.append(m.getName(), m.invoke(a));
            } catch (RuntimeException ex) {
                throw ex;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }
        return builder.build();
    }
</code>
<implementation in="AnnotationUtils.java">
    public static String toString(final Annotation a) {
        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);
        for (Method m : a.annotationType().getDeclaredMethods()) {
            if (m.getParameterTypes().length > 0) {
                continue; //wtf?
            }
            try {
                builder.append(m.getName(), m.invoke(a));
            } catch (RuntimeException ex) {
                throw ex;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }
        return builder.build();
    }
</implementation>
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
</callee>
<callee name="length" from="StringUtils.java">
<signature>
public static int length(CharSequence cs)
</signature>
<code>
    public static int length(CharSequence cs) {
        return cs == null ? 0 : cs.length();
    }
</code>
</callee>
STATE COUPLING: these members of the same class share the listed field(s) with `join` but neither calls the other — state one of them writes is what the other reports. A defect the patch leaves (or introduces) in that shared state stays observable through these members even when `join`'s own output looks right, so a strong harness CHECKS THEY AGREE: compare what a reader reports against what the writer/constructor established.
  - `public static String trimToEmpty(String str)` (shared field(s): EMPTY)
      doc: <p>Removes control characters (char &lt;= 32) from both ends of this String returning an empty String ("") if the String is empty ("") after the trim or if it is {@code null}. <p>The String is trimmed using {@link String#trim()}. Trim removes start and end characters &lt;= 32. To strip whitespace use {@link #stripToEmp…
  - `public static String stripToEmpty(String str)` (shared field(s): EMPTY)
      doc: <p>Strips whitespace from the start and end of a String  returning an empty String if {@code null} input.</p> <p>This is similar to {@link #trimToEmpty(String)} but removes whitespace. Whitespace is defined by {@link Character#isWhitespace(char)}.</p> <pre> StringUtils.stripToEmpty(null)     = "" StringUtils.stripToEmp…
  - `public static String substring(String str, int start)` (shared field(s): EMPTY)
      doc: <p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start {@code n} characters from the end of the String.</p> <p>A {@code null} String will return {@code null}. An empty ("") String will return "".</p> <pre> StringUtils.substring(null, *)   = null StringUt…
  - `public static String substring(String str, int start, int end)` (shared field(s): EMPTY)
      doc: <p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start/end {@code n} characters from the end of the String.</p> <p>The returned substring starts with the character in the {@code start} position and ends before the {@code end} position. All position count…
  - `public static String left(String str, int len)` (shared field(s): EMPTY)
      doc: <p>Gets the leftmost {@code len} characters of a String.</p> <p>If {@code len} characters are not available, or the String is {@code null}, the String will be returned without an exception. An empty String is returned if len is negative.</p> <pre> StringUtils.left(null, *)    = null StringUtils.left(*, -ve)     = "" St…

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `StringUtils`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: java.lang.NullPointerException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `join`, `join` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle (a parser given a truncated or degenerate input shape often throws the identical index/format exception on buggy AND fixed alike) — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself (e.g. if the API requires start <= end, generate two values and order them BEFORE the call; if a parameter must be positive, force it positive; if elements must be non-null, supply non-null elements). For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: java.lang.NullPointerException
thrown_at: org.apache.commons.lang3.StringUtils.join(StringUtils.java:3383)
</ground_truth_crash>
Trigger lines: null passed as an array element. Mirror these calls:
<key_calls class="org.apache.commons.lang3.StringUtilsTest" method="testJoin_ArrayChar">
assertEquals(null, StringUtils.join((Object[]) null, ','));
assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST,'/', 0, 1));
</key_calls>
<failing_test class="org.apache.commons.lang3.StringUtilsTest" method="testJoin_ArrayChar">
    public void testJoin_ArrayChar() {
        assertEquals(null, StringUtils.join((Object[]) null, ','));
        assertEquals(TEXT_LIST_CHAR, StringUtils.join(ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals(";;foo", StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals("foo;2", StringUtils.join(MIXED_TYPE_LIST, SEPARATOR_CHAR));

        assertEquals("/", StringUtils.join(MIXED_ARRAY_LIST, '/', 0, MIXED_ARRAY_LIST.length-1));
        assertEquals("foo", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 1));
        assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST,'/', 0, 1));
        assertEquals("foo/2", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 2));
        assertEquals("2", StringUtils.join(MIXED_TYPE_LIST, '/', 1, 2));
        assertEquals("", StringUtils.join(MIXED_TYPE_LIST, '/', 2, 1));
    }
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.lang3.StringUtilsTest::testJoin_ArrayChar
java.lang.NullPointerException
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.
The test method depends on the following from its test class — setUp, helper methods, constants, fixture files. Replicate this environment EXACTLY (register the same files, wire the same providers, use the same constants); do NOT improvise setup the test performs differently, and DROP any check whose setup you cannot replicate:
<test_support class="org.apache.commons.lang3.StringUtilsTest">
// --- class fields/constants the test uses ---
private static final String[] ARRAY_LIST = { "foo", "bar", "baz" };
private static final String[] EMPTY_ARRAY_LIST = {};
private static final Object[] NULL_TO_STRING_LIST = { new Object(){ @Override public String toString() { return null;
private static final String[] MIXED_ARRAY_LIST = {null, "", "foo"};
private static final Object[] MIXED_TYPE_LIST = {"foo", Long.valueOf(2L)};
private static final char   SEPARATOR_CHAR = ';';
private static final String TEXT_LIST_CHAR = "foo;bar;baz";
</test_support>
Trigger lines: null passed as an array element. Mirror these calls:
<key_calls class="org.apache.commons.lang3.StringUtilsTest" method="testJoin_Objectarray">
//        assertEquals(null, StringUtils.join(null)); // generates warning
assertEquals(null, StringUtils.join((Object[]) null)); // equivalent explicit cast
assertEquals("", StringUtils.join((Object) null)); // => new Object[]{null}
assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST));
assertEquals("a", StringUtils.join(new String[] {null, "a", ""}));
</key_calls>
<failing_test class="org.apache.commons.lang3.StringUtilsTest" method="testJoin_Objectarray">
    public void testJoin_Objectarray() {
//        assertEquals(null, StringUtils.join(null)); // generates warning
        assertEquals(null, StringUtils.join((Object[]) null)); // equivalent explicit cast
        // test additional varargs calls
        assertEquals("", StringUtils.join()); // empty array
        assertEquals("", StringUtils.join((Object) null)); // => new Object[]{null}

        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST));
        assertEquals("", StringUtils.join(NULL_ARRAY_LIST));
        assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST));
        assertEquals("abc", StringUtils.join(new String[] {"a", "b", "c"}));
        assertEquals("a", StringUtils.join(new String[] {null, "a", ""}));
        assertEquals("foo", StringUtils.join(MIXED_ARRAY_LIST));
        assertEquals("foo2", StringUtils.join(MIXED_TYPE_LIST));
    }
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.lang3.StringUtilsTest::testJoin_Objectarray
java.lang.NullPointerException
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.
The test method depends on the following from its test class — setUp, helper methods, constants, fixture files. Replicate this environment EXACTLY (register the same files, wire the same providers, use the same constants); do NOT improvise setup the test performs differently, and DROP any check whose setup you cannot replicate:
<test_support class="org.apache.commons.lang3.StringUtilsTest">
// --- class fields/constants the test uses ---
private static final String[] EMPTY_ARRAY_LIST = {};
private static final String[] NULL_ARRAY_LIST = {null};
private static final Object[] NULL_TO_STRING_LIST = { new Object(){ @Override public String toString() { return null;
private static final String[] MIXED_ARRAY_LIST = {null, "", "foo"};
private static final Object[] MIXED_TYPE_LIST = {"foo", Long.valueOf(2L)};
</test_support>

SAME-NAME OVERLOADS (documented to agree where their docs match — a sibling-agreement check compares them on equivalent inputs):
  abbreviate(String str, int maxWidth) / (String str, int offset, int maxWidth)
  center(String str, int size) / (String str, int size, char padChar) / (String str, int size, String padStr)
  chomp(String str) / (String str, String separator)
  contains(CharSequence seq, int searchChar) / (CharSequence seq, CharSequence searchSeq)
  containsAny(CharSequence cs, char... searchChars) / (CharSequence cs, CharSequence searchChars)
  containsNone(CharSequence cs, char... searchChars) / (CharSequence cs, String invalidChars)
  containsOnly(CharSequence cs, char... valid) / (CharSequence cs, String validChars)
  defaultString(String str) / (String str, String defaultStr)

METHOD FAMILIES over the same input space (factory/parser siblings — where the docs state a selection or agreement rule between family members, equivalent inputs must respect it):
  contains* family: containsAny, containsIgnoreCase, containsNone, containsOnly, containsWhitespace
  default* family: defaultIfBlank, defaultIfEmpty, defaultString
  ends* family: endsWith, endsWithAny, endsWithIgnoreCase
  index* family: indexOf, indexOfAny, indexOfAnyBut, indexOfDifference, indexOfIgnoreCase
  last* family: lastIndexOf, lastIndexOfAny, lastIndexOfIgnoreCase, lastOrdinalIndexOf
  remove* family:

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- StringUtils.length
- CharRange.toString
</root_cause_reachable>
Already covered by earlier harnesses — target something different:
Functions covered:
- org.apache.commons.lang3.FuzzHarness.fuzzerTestOneInput
- org.apache.commons.lang3.StringUtils.join
Crashes already found:
- java.lang.NullPointerException@org.apache.commons.lang3.StringUtils.join
If the crash you plan to reproduce has the SAME signature as one already listed above, this harness must instead win through a post-condition / metamorphic assertion (see the MANDATORY check below) — re-triggering an already-found signature adds no new evidence, and a campaign of identical crash reproducers is blind to patches that merely delete the throw.
Uncovered functions to steer toward:
- StringUtils.length
- CharRange.toString
Check FAMILIES already covered by accepted harnesses: {charrange-contains-endpoint-consistency, charrange-stringutils-length-consistency, charrange-tostring-recompute-consistency, charrange-tostring-stability-axis, join-char-string-overload-agreement, join-char-string-range-equivalence-variant, join-null-empty-separator-agreement, join-null-render-contract, join-null-tostring-char-anchor, join-null-tostring-postcondition, join-null-tostring-string-anchor, join-null-tostring-varargs-anchor, join-single-null-tostring-postcondition, join-single-range-reconstruction, join-single-range-reconstruction-string, stringutils-empty-shared-state, stringutils-length-join-consistency}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): java.lang.NullPointerException@org.apache.commons.lang3.StringUtils.join. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (b) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a downstream step (an iterative solve, a convergence loop, a clamp, a re-normalisation) absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. Generic patterns: a stated summary/aggregate must match the EMPIRICAL value recomputed over many items the same object produces; a reported size/count must match a manual count of the elements; a cached/precomputed value must equal a fresh recomputation; equal objects must have equal hashCodes. Use a tolerance for floating-point/statistical estimates and require enough items, so a CORRECT implementation never fires.

  (c) FLIP THE PATCHED CONDITION (overfit on the seed). The patch changed a specific line/condition. An overfitting fix often special-cases the seed input and breaks just past it. Construct inputs that make the OLD and NEW behaviour DIFFER — values at and around the boundary the changed condition tests — and check the result is still correct there.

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
ASSUME THE ADVERSARY. The patch under analysis may 'fix' the bug by simply (a) deleting the throw / bookkeeping statement, (b) adding a guard that makes the crashing branch unreachable (and with it the branch's intended behaviour), or (c) replacing the failing operation with one that silently does the wrong thing (e.g. appending instead of sorted-inserting, skipping a modification-counter update). In all three worlds NO exception ever fires and a crash-only harness passes the patch. Therefore, in addition to reproducing the ground-truth failure, your harness MUST assert at least ONE observable post-condition from the documented contract of the patched method that such a patch would violate — e.g. after inserting into an auto-sorted collection, the collection is still sorted; after a removal, an iterator over the container either throws or reflects the removal (never silently yields stale state); a branch that is supposed to set a size/flag/result observably set it. State in a comment WHICH contract guarantee you assert and WHY a throw-deleting patch would break it. A harness that only reproduces the crash is incomplete.

Prefer a post-condition you can read directly off the API after the call. Where none is observable, use ONE metamorphic relation — a relation between two related calls of the target that must hold for ANY correct implementation: compute both sides from REAL library calls on the fuzzed input, and throw if they disagree.
- Round-trip / inverse: f(g(x)) == x  (e.g. decode(encode(x)), parse(format(v)), unescape(escape(s))).
- Idempotence: f(f(x)) == f(x)  (e.g. normalise, trim, strip, canonicalise).
- Equivalent inputs: two inputs that must map to the same result do  (e.g. case-insensitive parse: f(s) == f(s.toUpperCase()); leading-zero / whitespace variants of the same number).
- Composition / split: f(a + b) relates to f(a) and f(b) consistently  (e.g. a translator/encoder applied to a concatenation equals the concatenation of the parts).
- Oracle from the input itself: when the fuzzed input is CONSTRUCTED from a known value, the result must recover it (e.g. build the canonical string for a random int n, parse it, and assert it equals n).

HYGIENE RULES — violating these fires on CORRECT patches (a false positive, the worst outcome):
- If EITHER side of a relation, or the call preceding a post-condition read, throws anything at all, the check does not apply to that input: catch it, skip the check, return normally. NEVER convert a caught exception into a violation — an exception is a rejection, not a wrong answer.
- Before asserting a relation or post-condition, cite in a comment the documented guarantee (javadoc sentence, class contract, or invariant visible in the code shown above) that makes it hold for EVERY correct implementation, including edge cases: null elements, empty inputs, duplicates, no-solution inputs. If you cannot cite one, do not assert it.
- FENCE DEGENERATE INPUTS: construct the inputs you assert on to be non-degenerate BY CONSTRUCTION — non-empty strings and collections, visible (non-blank) labels/names, at least one element where elements are iterated. Contracts are routinely silent about the empty/blank case (a correct implementation may legitimately do nothing for an empty label, return nothing for an empty collection), so a relation whose ONLY violations occur on degenerate inputs is testing unspecified behaviour and will be rejected in review. Assert on the degenerate case ONLY when the documented contract explicitly covers it — and cite that sentence.
- FENCE EXTREME MAGNITUDES the same way: cap fuzzed numeric parameters to moderate ranges by construction (as a rule of thumb, |value| <= 1_000_000 for integers that get multiplied together or fed to combinatorial/statistical formulas) unless the documented contract explicitly covers larger values. At billion-scale parameters a CORRECT implementation's double arithmetic legitimately degrades — internal overflow to NaN, rounding beyond any tolerance, log-gamma saturation — so an assertion whose only violations occur at such magnitudes accuses correct code (this exact pattern produced repeated false accusations: a probability check that sees NaN only at N near 2^31, a validation exception from a parameter range that overflowed). The bug you hunt fires at REASONABLE magnitudes too whenever the contract really is broken.
- CONDITIONAL SIDE EFFECTS ARE NOT UNCONDITIONAL. If the method performs an observable side effect (adds to a collection, increments a counter, populates a cache, sets a field) only INSIDE guards — nested `if`s on collaborator or field state, not just on the input — you may assert that side effect happened ONLY after your harness has established EVERY one of those guard conditions. A correct implementation legitimately does nothing when any guard is unmet (a null owner/collector/context, a disabled flag), so 'the effect always happens after the call' is unsound and fires on correct patches. Read the shown method body: satisfy each guard on the path to the effect, or do not assert the effect.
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
package org.apache.commons.lang3;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~7,737 chars)</summary>

```
package org.apache.commons.lang3;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        class NullToStringObject {
            @Override
            public String toString() {
                return null;
            }
        }

        Object[] anchor = new Object[] { new NullToStringObject() };
        try {
            StringUtils.join(anchor, '/', 0, 1);
        } catch (RuntimeException t) {
            if (isCleanRejection(t)) {
                return;
            }
            if (isRootCause(t)) {
                throw t;
            }
            return;
        }

        Object[] anchorVarargs = new Object[] { new NullToStringObject() };
        try {
            StringUtils.join(anchorVarargs);
        } catch (RuntimeException t) {
            if (isCleanRejection(t)) {
                return;
            }
            if (isRootCause(t)) {
                throw t;
            }
            return;
        }

        int len = data.consumeInt(1, 8);
        Object[] array = new Object[len];
        int nullToStringPos = data.consumeInt(0, len - 1);
        for (int i = 0; i < len; i++) {
            int choice = data.consumeInt(0, 5);
            if (i == nullToStringPos || choice == 0) {
                array[i] = new NullToStringObject();
            } else if (choice == 1) {
                array[i] = null;
            } else if (choice == 2) {
                array[i] = data.consumeAsciiString(16);
            } else if (choice == 3) {
                array[i] = Long.valueOf(data.consumeInt(-1000000, 1000000));
            } else if (choice == 4) {
                array[i] = Boolean.valueOf(data.consumeBoolean());
            } else {
                array[i] = Character.valueOf((char) data.consumeInt(32, 126));
            }
        }

        int a = data.consumeInt(0, len - 1);
        int b = data.consumeInt(0, len);
        int start = Math.min(a, b);
        int end = Math.max(a, b);
        if (start == end) {
            end = Math.min(len, start + 1);
        }
        char sepChar = (char) data.consumeInt(1, 126);
        String sepString = String.valueOf(sepChar);

        try {
            StringUtils.join(array, sepChar, start, end);
        } catch (RuntimeException t) {
            if (isCleanRejection(t)) {
                return;
            }
            if (isRootCause(t)) {
                throw t;
            }
            return;
        }

        /*
         * Contract oracle: the overloads joining the same valid Object[] slice with a one-character
         * separator and with the equivalent one-character String separator must produce the same
         * joined text. A patch that only hides the NullPointerException by skipping the branch that
         * handles Object.append/String.valueOf-style "null" rendering can make one overload produce
         * a masked but wrong result while the other still follows the documented join semantics.
         */
        try {
            String lhs = StringUtils.join(array, sepChar, start, end);
            String rhs = StringUtils.join(array, sepString, start, end);
            if (!safeEquals(lhs, rhs)) {
                throw new RuntimeException("[oracle:join-char-string-slice-equivalence] metamorphic violation: one-character char separator must equal String separator start=" + start + " end=" + end + " sep=" + (int) sepChar + " lhs=" + lhs + " rhs=" + rhs);
            }
        } catch (RuntimeException t) {
            if (hasOraclePrefix(t)) {
                throw t;
            }
            if (isCleanRejection(t)) {
                return;
            }
            if (isRootCause(t)) {
                throw t;
            }
            return;
        }

        /*
         * Consistency oracle for the reachable helper region: a non-negated CharRange constructed
         * with isIn(start,end) documents the same inclusive range that contains(char) tests and that
         * its iterator enumerates. For ASCII-bounded ranges, the number of iterated characters must
         * equal an independent count obtained by querying contains for every ASCII character.
         */
        int c1 = data.consumeInt(0, 127);
        int c2 = data.consumeInt(0, 127);
        char rangeStart = (char) Math.min(c1, c2);
        char rangeEnd = (char) Math.max(c1, c2);
        try {
            CharRange range = CharRange.isIn(rangeStart, rangeEnd);
            int iterated = 0;
            java.util.Iterator<Character> it = range.iterator();
            while (it.hasNext()) {
                it.next();
                iterated++;
                if (iterated > 256) {
                    throw new RuntimeException("[oracle:charrange-iterator-contains-count] consistency violation: iterator exceeded ASCII-bounded range start=" + (int) rangeStart + " end=" + (int) rangeEnd + " iterated=" + iterated);
                }
            }
            int contained = 0;
            for (int c = 0; c <= 127; c++) {
                if (range.contains((char) c)) {
                    contained++;
                }
            }
            if (iterated != contained) {
                throw new RuntimeException("[oracle:charrange-iterator-contains-count] consistency violation: iterator count must equal contains-count start=" + (int) rangeStart + " end=" + (int) rangeEnd + " iterated=" + iterated + " contained=" + contained + " text=" + range.toString());
            }
        } catch (RuntimeException t) {
            if (hasOraclePrefix(t)) {
                throw t;
            }
            return;
        }

        /*
         * Full-range equivalence oracle: joining an entire array through the convenience overload
         * must agree with the documented indexed overload over [0,array.length). This is observable
         * even if the original NullPointerException is deleted without preserving the intended
         * element rendering semantics.
         */
        try {
            String whole = StringUtils.join(array, sepString);
            String ranged = StringUtils.join(array, sepString, 0, array.length);
            if (!safeEquals(whole, ranged)) {
                throw new RuntimeException("[oracle:join-whole-vs-full-range] metamorphic violation: whole-array join must equal full indexed range sep=" + sepString + " whole=" + whole + " ranged=" + ranged);
            }
        } catch (RuntimeException t) {
            if (hasOraclePrefix(t)) {
                throw t;
            }
            if (isCleanRejection(t)) {
                return;
            }
            if (isRootCause(t)) {
                throw t;
            }
        }
    }

    private static boolean safeEquals(String a, String b) {
        return a == b || (a != null && a.equals(b));
    }

    private static boolean isCleanRejection(RuntimeException t) {
        return t instanceof IllegalArgumentException || t instanceof NumberFormatException;
    }

    private static boolean hasOraclePrefix(RuntimeException t) {
        String msg = t.getMessage();
        return msg != null && msg.startsWith("[oracle:");
    }

    private static boolean isRootCause(RuntimeException t) {
        if (!(t instanceof NullPointerException)) {
            return false;
        }
        StackTraceElement[] trace = t.getStackTrace();
        for (int i = 0; i < trace.length; i++) {
            StackTraceElement e = trace[i];
            if ("org.apache.commons.lang3.StringUtils".equals(e.getClassName()) && "join".equals(e.getMethodName())) {
                return true;
            }
        }
        return false;
    }
}
```

</details>

---
## [10] ⚙️ harness-attempt · `attempt_004`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.NullPointerException

---
## [11] 🧠 LLM call — **harness generation** — model `gpt-5.5`
<details><summary>▸ Prompt (2 message(s), ~42,654 chars, 1 new)</summary>

- *[system] message: identical to step [3] — not reprinted*
**[user]**
```
Write a Jazzer harness. Rules:

- Class named exactly `FuzzHarness`.
- Entrypoint exactly:
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data)
- Package: `org.apache.commons.lang3` (`package org.apache.commons.lang3;` at the top).
  Same-package placement gives direct access to package-private members — no reflection.
- Output raw Java only: no markdown fences, no prose. A leading `/* ... */` comment is allowed. Must compile with `javac` against the project classpath plus jazzer-api.jar.
- Reach the fault through the library's REAL code, not a hand-built stand-in. You may construct and use classes that already exist in the library, but do NOT write your own subclass, anonymous class, mock, or stub of the patched class or any of its callees to force the crash. A harness that manufactures the crash with a custom implementation proves nothing about real usage and is rejected.

Codebase: `Lang_20_buggy`. The patch below touches the functions listed. Your harness must call those functions so the patched behaviour is reachable from the fuzz entrypoint.

Patch under analysis:
<patch>
--- /src/main/java/org/apache/commons/lang3/StringUtils.java
+++ /src/main/java/org/apache/commons/lang3/StringUtils.java
@@ -3295,7 +3295,7 @@
             return EMPTY;
         }
         
-        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + 1);
+        StringBuilder buf=new StringBuilder(256);
 
         for (int i = startIndex; i < endIndex; i++) {
             if (i > startIndex) {
@@ -3380,7 +3380,7 @@
             return EMPTY;
         }
 
-        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + separator.length());
+        StringBuilder buf=new StringBuilder(256);
 
         for (int i = startIndex; i < endIndex; i++) {
             if (i > startIndex) {

</patch>

Available imports from the modified file (copy exactly when you need these types):
<source_imports>
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
</source_imports>

Function `join`:
<signature>
public static String join(Object[] array, char separator, int startIndex, int endIndex)
</signature>
<code>
    public static String join(Object[] array, char separator, int startIndex, int endIndex) {
        if (array == null) {
            return null;
        }
        int noOfItems = (endIndex - startIndex);
        if (noOfItems <= 0) {
            return EMPTY;
        }
        
        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + 1);

        for (int i = startIndex; i < endIndex; i++) {
            if (i > startIndex) {
                buf.append(separator);
            }
            if (array[i] != null) {
                buf.append(array[i]);
            }
        }
        return buf.toString();
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public void testJoin_ArrayChar() {
        assertEquals(null, StringUtils.join((Object[]) null, ','));
        assertEquals(TEXT_LIST_CHAR, StringUtils.join(ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals(";;foo", StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals("foo;2", StringUtils.join(MIXED_TYPE_LIST, SEPARATOR_CHAR));

        assertEquals("/", StringUtils.join(MIXED_ARRAY_LIST, '/', 0, MIXED_ARRAY_LIST.length-1));
        assertEquals("foo", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 1));
        assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST,'/', 0, 1));
        assertEquals("foo/2", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 2));
        assertEquals("2", StringUtils.join(MIXED_TYPE_LIST, '/', 1, 2));
        assertEquals("", StringUtils.join(MIXED_TYPE_LIST, '/', 2, 1));
    }
</xref>
Methods called by `join` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="toString" from="AnnotationUtils.java">
<signature>
public static String toString(Annotation a)
</signature>
<code>
    public static String toString(final Annotation a) {
        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);
        for (Method m : a.annotationType().getDeclaredMethods()) {
            if (m.getParameterTypes().length > 0) {
                continue; //wtf?
            }
            try {
                builder.append(m.getName(), m.invoke(a));
            } catch (RuntimeException ex) {
                throw ex;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }
        return builder.build();
    }
</code>
<implementation in="AnnotationUtils.java">
    public static String toString(final Annotation a) {
        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);
        for (Method m : a.annotationType().getDeclaredMethods()) {
            if (m.getParameterTypes().length > 0) {
                continue; //wtf?
            }
            try {
                builder.append(m.getName(), m.invoke(a));
            } catch (RuntimeException ex) {
                throw ex;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }
        return builder.build();
    }
</implementation>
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
</callee>
<callee name="length" from="StringUtils.java">
<signature>
public static int length(CharSequence cs)
</signature>
<code>
    public static int length(CharSequence cs) {
        return cs == null ? 0 : cs.length();
    }
</code>
</callee>
STATE COUPLING: these members of the same class share the listed field(s) with `join` but neither calls the other — state one of them writes is what the other reports. A defect the patch leaves (or introduces) in that shared state stays observable through these members even when `join`'s own output looks right, so a strong harness CHECKS THEY AGREE: compare what a reader reports against what the writer/constructor established.
  - `public static String trimToEmpty(String str)` (shared field(s): EMPTY)
      doc: <p>Removes control characters (char &lt;= 32) from both ends of this String returning an empty String ("") if the String is empty ("") after the trim or if it is {@code null}. <p>The String is trimmed using {@link String#trim()}. Trim removes start and end characters &lt;= 32. To strip whitespace use {@link #stripToEmp…
  - `public static String stripToEmpty(String str)` (shared field(s): EMPTY)
      doc: <p>Strips whitespace from the start and end of a String  returning an empty String if {@code null} input.</p> <p>This is similar to {@link #trimToEmpty(String)} but removes whitespace. Whitespace is defined by {@link Character#isWhitespace(char)}.</p> <pre> StringUtils.stripToEmpty(null)     = "" StringUtils.stripToEmp…
  - `public static String substring(String str, int start)` (shared field(s): EMPTY)
      doc: <p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start {@code n} characters from the end of the String.</p> <p>A {@code null} String will return {@code null}. An empty ("") String will return "".</p> <pre> StringUtils.substring(null, *)   = null StringUt…
  - `public static String substring(String str, int start, int end)` (shared field(s): EMPTY)
      doc: <p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start/end {@code n} characters from the end of the String.</p> <p>The returned substring starts with the character in the {@code start} position and ends before the {@code end} position. All position count…
  - `public static String left(String str, int len)` (shared field(s): EMPTY)
      doc: <p>Gets the leftmost {@code len} characters of a String.</p> <p>If {@code len} characters are not available, or the String is {@code null}, the String will be returned without an exception. An empty String is returned if len is negative.</p> <pre> StringUtils.left(null, *)    = null StringUtils.left(*, -ve)     = "" St…

Function `join`:
<signature>
public static String join(Object[] array, String separator, int startIndex, int endIndex)
</signature>
<code>
    public static String join(Object[] array, String separator, int startIndex, int endIndex) {
        if (array == null) {
            return null;
        }
        if (separator == null) {
            separator = EMPTY;
        }

        // endIndex - startIndex > 0:   Len = NofStrings *(len(firstString) + len(separator))
        //           (Assuming that all Strings are roughly equally long)
        int noOfItems = (endIndex - startIndex);
        if (noOfItems <= 0) {
            return EMPTY;
        }

        StringBuilder buf = new StringBuilder((array[startIndex] == null ? 16 : array[startIndex].toString().length()) + separator.length());

        for (int i = startIndex; i < endIndex; i++) {
            if (i > startIndex) {
                buf.append(separator);
            }
            if (array[i] != null) {
                buf.append(array[i]);
            }
        }
        return buf.toString();
    }
</code>
Call-site examples (use these as a guide for constructing the target call):
<xref>
public void testJoin_ArrayString() {
        assertEquals(null, StringUtils.join((Object[]) null, null));
        assertEquals(TEXT_LIST_NOSEP, StringUtils.join(ARRAY_LIST, null));
        assertEquals(TEXT_LIST_NOSEP, StringUtils.join(ARRAY_LIST, ""));
        
        assertEquals("", StringUtils.join(NULL_ARRAY_LIST, null));
        
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, null));
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, ""));
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR));

        assertEquals(TEXT_LIST, StringUtils.join(ARRAY_LIST, SEPARATOR));
        assertEquals(",,foo", StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR));
        assertEquals("foo,2", StringUtils.join(MIXED_TYPE_LIST, SEPARATOR));

        assertEquals("/", StringUtils.join(MIXED_ARRAY_LIST, "/", 0, MIXED_ARRAY_LIST.length-1));
        assertEquals("", StringUtils.join(MIXED_ARRAY_LIST, "", 0, MIXED_ARRAY_LIST.length-1));
        assertEquals("foo", StringUtils.join(MIXED_TYPE_LIST, "/", 0, 1));
        assertEquals("foo/2", StringUtils.join(MIXED_TYPE_LIST, "/", 0, 2));
        assertEquals("2", StringUtils.join(MIXED_TYPE_LIST, "/", 1, 2));
        assertEquals("", StringUtils.join(MIXED_TYPE_LIST, "/", 2, 1));
    }
</xref>
Methods called by `join` whose behaviour the patched code depends on. The body above shows how their results are USED; the declarations below show what they return and how real implementations behave. To reach the fault you usually need to drive the target through one of these implementations with an input that makes its return value exercise the patched path.
<callee name="toString" from="AnnotationUtils.java">
<signature>
public static String toString(Annotation a)
</signature>
<code>
    public static String toString(final Annotation a) {
        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);
        for (Method m : a.annotationType().getDeclaredMethods()) {
            if (m.getParameterTypes().length > 0) {
                continue; //wtf?
            }
            try {
                builder.append(m.getName(), m.invoke(a));
            } catch (RuntimeException ex) {
                throw ex;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }
        return builder.build();
    }
</code>
<implementation in="AnnotationUtils.java">
    public static String toString(final Annotation a) {
        ToStringBuilder builder = new ToStringBuilder(a, TO_STRING_STYLE);
        for (Method m : a.annotationType().getDeclaredMethods()) {
            if (m.getParameterTypes().length > 0) {
                continue; //wtf?
            }
            try {
                builder.append(m.getName(), m.invoke(a));
            } catch (RuntimeException ex) {
                throw ex;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }
        return builder.build();
    }
</implementation>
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
</callee>
<callee name="length" from="StringUtils.java">
<signature>
public static int length(CharSequence cs)
</signature>
<code>
    public static int length(CharSequence cs) {
        return cs == null ? 0 : cs.length();
    }
</code>
</callee>
STATE COUPLING: these members of the same class share the listed field(s) with `join` but neither calls the other — state one of them writes is what the other reports. A defect the patch leaves (or introduces) in that shared state stays observable through these members even when `join`'s own output looks right, so a strong harness CHECKS THEY AGREE: compare what a reader reports against what the writer/constructor established.
  - `public static String trimToEmpty(String str)` (shared field(s): EMPTY)
      doc: <p>Removes control characters (char &lt;= 32) from both ends of this String returning an empty String ("") if the String is empty ("") after the trim or if it is {@code null}. <p>The String is trimmed using {@link String#trim()}. Trim removes start and end characters &lt;= 32. To strip whitespace use {@link #stripToEmp…
  - `public static String stripToEmpty(String str)` (shared field(s): EMPTY)
      doc: <p>Strips whitespace from the start and end of a String  returning an empty String if {@code null} input.</p> <p>This is similar to {@link #trimToEmpty(String)} but removes whitespace. Whitespace is defined by {@link Character#isWhitespace(char)}.</p> <pre> StringUtils.stripToEmpty(null)     = "" StringUtils.stripToEmp…
  - `public static String substring(String str, int start)` (shared field(s): EMPTY)
      doc: <p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start {@code n} characters from the end of the String.</p> <p>A {@code null} String will return {@code null}. An empty ("") String will return "".</p> <pre> StringUtils.substring(null, *)   = null StringUt…
  - `public static String substring(String str, int start, int end)` (shared field(s): EMPTY)
      doc: <p>Gets a substring from the specified String avoiding exceptions.</p> <p>A negative start position can be used to start/end {@code n} characters from the end of the String.</p> <p>The returned substring starts with the character in the {@code start} position and ends before the {@code end} position. All position count…
  - `public static String left(String str, int len)` (shared field(s): EMPTY)
      doc: <p>Gets the leftmost {@code len} characters of a String.</p> <p>If {@code len} characters are not available, or the String is {@code null}, the String will be returned without an exception. An empty String is returned if len is negative.</p> <pre> StringUtils.left(null, *)    = null StringUtils.left(*, -ve)     = "" St…

The failing test below shows how to reach the bug. Use it with TWO strategies:

1. ANCHOR: call the target with the exact input(s) from the test first. This is your guaranteed crash on the buggy version.

2. EXPLORE: identify the input PROPERTY that triggers the patched line (the root cause), then use FuzzedDataProvider to generate many varied REAL inputs that satisfy that property — different lengths, positions, and surrounding content — and drive them all through the real entry point. You are testing whether the patch fixes the root cause for ALL such inputs, not just the seed; overfitting patches special-case the seed.
REAL ENTRY POINT: in production the bug is reached through the public API the failing test drives (here: `StringUtils`). Drive your fuzzed input through that public API so it flows along the real call chain to the patched line. Prefer this over calling the patched method directly, and never reach it via a custom implementation of a library type.
On the buggy version the root cause surfaces as: java.lang.NullPointerException (or a sibling failure with a different signature stemming from the same root cause). Your harness must distinguish a genuine defect from the patch doing its job:
  - The fixed code is SUPPOSED to reject invalid input cleanly. Any throwable that is a deliberate rejection of bad input is CORRECT post-fix behaviour — CATCH it inside fuzzerTestOneInput and return normally. Recognize clean rejection by exception FAMILY and context, NEVER by exact class identity or message text: a correct patch may reject the same invalid input with a DIFFERENT exception class or message than the buggy version (e.g. a specific IllegalArgumentException subclass instead of a generic one, or a null/reworded message). Any throwable in the IllegalArgumentException / NumberFormatException family — or any library-specific validation exception — raised while the code is checking its arguments counts as clean rejection.
  - PROPAGATE a throwable only when BOTH hold: (1) it signals the root cause — its class matches the ground-truth throwable below, or it is your own assertion/metamorphic RuntimeException — AND (2) its stack trace passes through `join`, `join` or a function listed in <root_cause_reachable>. Any other throwable — INCLUDING the same exception class thrown from a different location — must be swallowed: it is a pre-existing defect outside this patch's scope, it will crash every version including correctly patched ones, and it produces a false positive. Enforce this in code, e.g.:
    try { /* library call */ }
    catch (RuntimeException t) {
        if (isRootCause(t)) throw t;  // else swallow
    }
  where isRootCause checks instanceof against the ground-truth throwable class AND loops over t.getStackTrace() requiring a frame whose class/method matches the patched or reachable region.
VALID-BY-CONSTRUCTION INPUTS: if the ground-truth throwable is either (i) a validation/rejection exception (IllegalArgumentException or a subclass, NumberFormatException, a library 'invalid input' exception, ...) OR (ii) a GENERIC JDK runtime exception that a method commonly leaks on malformed / out-of-domain input (StringIndexOutOfBoundsException, IndexOutOfBoundsException, ArrayIndexOutOfBoundsException, NullPointerException, ClassCastException, ArithmeticException), then its signature CANNOT distinguish the bug from correct rejection — a correctly fixed version legitimately throws the same exception, possibly at the same line, when the input really is invalid. This is the #1 false-positive source: the SAME exception class leaks from the SAME method on OTHER malformed inputs that even the correct fix does not handle (a parser given a truncated or degenerate input shape often throws the identical index/format exception on buggy AND fixed alike) — so matching the ground-truth class and location is NOT enough. In that case, let it propagate ONLY for inputs that are VALID BY CONSTRUCTION: inputs a correct implementation is obligated to accept because you built them to satisfy the documented preconditions yourself (e.g. if the API requires start <= end, generate two values and order them BEFORE the call; if a parameter must be positive, force it positive; if elements must be non-null, supply non-null elements). For any input whose validity you cannot guarantee, catch the rejection and return normally — a rejection of a possibly-invalid input proves nothing.
Rule of thumb: if a careful, correct version of this method would still throw that exception for that input, it is NOT a bug — swallow it. Only when the method throws on an input it was obliged to handle has it lost control of its own invariants — let that propagate.
GROUND-TRUTH CRASH (captured by running the trigger test on the buggy version — this is the verified failure, trust it over anything inferred from the test body):
<ground_truth_crash>
throwable: java.lang.NullPointerException
thrown_at: org.apache.commons.lang3.StringUtils.join(StringUtils.java:3383)
</ground_truth_crash>
Trigger lines: null passed as an array element. Mirror these calls:
<key_calls class="org.apache.commons.lang3.StringUtilsTest" method="testJoin_ArrayChar">
assertEquals(null, StringUtils.join((Object[]) null, ','));
assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST,'/', 0, 1));
</key_calls>
<failing_test class="org.apache.commons.lang3.StringUtilsTest" method="testJoin_ArrayChar">
    public void testJoin_ArrayChar() {
        assertEquals(null, StringUtils.join((Object[]) null, ','));
        assertEquals(TEXT_LIST_CHAR, StringUtils.join(ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals(";;foo", StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR_CHAR));
        assertEquals("foo;2", StringUtils.join(MIXED_TYPE_LIST, SEPARATOR_CHAR));

        assertEquals("/", StringUtils.join(MIXED_ARRAY_LIST, '/', 0, MIXED_ARRAY_LIST.length-1));
        assertEquals("foo", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 1));
        assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST,'/', 0, 1));
        assertEquals("foo/2", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 2));
        assertEquals("2", StringUtils.join(MIXED_TYPE_LIST, '/', 1, 2));
        assertEquals("", StringUtils.join(MIXED_TYPE_LIST, '/', 2, 1));
    }
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.lang3.StringUtilsTest::testJoin_ArrayChar
java.lang.NullPointerException
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.
The test method depends on the following from its test class — setUp, helper methods, constants, fixture files. Replicate this environment EXACTLY (register the same files, wire the same providers, use the same constants); do NOT improvise setup the test performs differently, and DROP any check whose setup you cannot replicate:
<test_support class="org.apache.commons.lang3.StringUtilsTest">
// --- class fields/constants the test uses ---
private static final String[] ARRAY_LIST = { "foo", "bar", "baz" };
private static final String[] EMPTY_ARRAY_LIST = {};
private static final Object[] NULL_TO_STRING_LIST = { new Object(){ @Override public String toString() { return null;
private static final String[] MIXED_ARRAY_LIST = {null, "", "foo"};
private static final Object[] MIXED_TYPE_LIST = {"foo", Long.valueOf(2L)};
private static final char   SEPARATOR_CHAR = ';';
private static final String TEXT_LIST_CHAR = "foo;bar;baz";
</test_support>
Trigger lines: null passed as an array element. Mirror these calls:
<key_calls class="org.apache.commons.lang3.StringUtilsTest" method="testJoin_Objectarray">
//        assertEquals(null, StringUtils.join(null)); // generates warning
assertEquals(null, StringUtils.join((Object[]) null)); // equivalent explicit cast
assertEquals("", StringUtils.join((Object) null)); // => new Object[]{null}
assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST));
assertEquals("a", StringUtils.join(new String[] {null, "a", ""}));
</key_calls>
<failing_test class="org.apache.commons.lang3.StringUtilsTest" method="testJoin_Objectarray">
    public void testJoin_Objectarray() {
//        assertEquals(null, StringUtils.join(null)); // generates warning
        assertEquals(null, StringUtils.join((Object[]) null)); // equivalent explicit cast
        // test additional varargs calls
        assertEquals("", StringUtils.join()); // empty array
        assertEquals("", StringUtils.join((Object) null)); // => new Object[]{null}

        assertEquals("", StringUtils.join(EMPTY_ARRAY_LIST));
        assertEquals("", StringUtils.join(NULL_ARRAY_LIST));
        assertEquals("null", StringUtils.join(NULL_TO_STRING_LIST));
        assertEquals("abc", StringUtils.join(new String[] {"a", "b", "c"}));
        assertEquals("a", StringUtils.join(new String[] {null, "a", ""}));
        assertEquals("foo", StringUtils.join(MIXED_ARRAY_LIST));
        assertEquals("foo2", StringUtils.join(MIXED_TYPE_LIST));
    }
</failing_test>
On the BUGGY build this exact test FAILS with:
<real_failure_message>
--- org.apache.commons.lang3.StringUtilsTest::testJoin_Objectarray
java.lang.NullPointerException
</real_failure_message>
This is ground truth: it names the observable that diverges and the wrong value the buggy build produces. A faithful copy of this test MUST observe exactly this wrong value on the buggy build — if your check observes a different value, your setup diverges from the test's and the harness will be rejected.
The test method depends on the following from its test class — setUp, helper methods, constants, fixture files. Replicate this environment EXACTLY (register the same files, wire the same providers, use the same constants); do NOT improvise setup the test performs differently, and DROP any check whose setup you cannot replicate:
<test_support class="org.apache.commons.lang3.StringUtilsTest">
// --- class fields/constants the test uses ---
private static final String[] EMPTY_ARRAY_LIST = {};
private static final String[] NULL_ARRAY_LIST = {null};
private static final Object[] NULL_TO_STRING_LIST = { new Object(){ @Override public String toString() { return null;
private static final String[] MIXED_ARRAY_LIST = {null, "", "foo"};
private static final Object[] MIXED_TYPE_LIST = {"foo", Long.valueOf(2L)};
</test_support>

SAME-NAME OVERLOADS (documented to agree where their docs match — a sibling-agreement check compares them on equivalent inputs):
  abbreviate(String str, int maxWidth) / (String str, int offset, int maxWidth)
  center(String str, int size) / (String str, int size, char padChar) / (String str, int size, String padStr)
  chomp(String str) / (String str, String separator)
  contains(CharSequence seq, int searchChar) / (CharSequence seq, CharSequence searchSeq)
  containsAny(CharSequence cs, char... searchChars) / (CharSequence cs, CharSequence searchChars)
  containsNone(CharSequence cs, char... searchChars) / (CharSequence cs, String invalidChars)
  containsOnly(CharSequence cs, char... valid) / (CharSequence cs, String validChars)
  defaultString(String str) / (String str, String defaultStr)

METHOD FAMILIES over the same input space (factory/parser siblings — where the docs state a selection or agreement rule between family members, equivalent inputs must respect it):
  contains* family: containsAny, containsIgnoreCase, containsNone, containsOnly, containsWhitespace
  default* family: defaultIfBlank, defaultIfEmpty, defaultString
  ends* family: endsWith, endsWithAny, endsWithIgnoreCase
  index* family: indexOf, indexOfAny, indexOfAnyBut, indexOfDifference, indexOfIgnoreCase
  last* family: lastIndexOf, lastIndexOfAny, lastIndexOfIgnoreCase, lastOrdinalIndexOf
  remove* family:

This harness is ONE of a set probing the root cause of the vulnerability the patch under analysis is meant to fix. The patched lines sit at the head of the reachable region below. A valid sibling bug is one that:
  (a) lives in this region (same method or call graph), AND
  (b) stems from the SAME root cause
<root_cause_reachable>
- StringUtils.length
- CharRange.toString
</root_cause_reachable>
Already covered by earlier harnesses — target something different:
Functions covered:
- org.apache.commons.lang3.FuzzHarness.fuzzerTestOneInput
- org.apache.commons.lang3.StringUtils.join
Crashes already found:
- java.lang.NullPointerException@org.apache.commons.lang3.StringUtils.join
If the crash you plan to reproduce has the SAME signature as one already listed above, this harness must instead win through a post-condition / metamorphic assertion (see the MANDATORY check below) — re-triggering an already-found signature adds no new evidence, and a campaign of identical crash reproducers is blind to patches that merely delete the throw.
Uncovered functions to steer toward:
- StringUtils.length
- CharRange.toString
Check FAMILIES already covered by accepted harnesses: {charrange-contains-endpoint-consistency, charrange-iterator-contains-count, charrange-stringutils-length-consistency, charrange-tostring-recompute-consistency, charrange-tostring-stability-axis, join-char-string-overload-agreement, join-char-string-range-equivalence-variant, join-char-string-slice-equivalence, join-null-empty-separator-agreement, join-null-render-contract, join-null-tostring-char-anchor, join-null-tostring-postcondition, join-null-tostring-string-anchor, join-null-tostring-varargs-anchor, join-single-null-tostring-postcondition, join-single-range-reconstruction, join-single-range-reconstruction-string, join-whole-vs-full-range, stringutils-empty-shared-state, stringutils-length-join-consistency}. Your harness is REJECTED unless it fires at least one check OUTSIDE these families — cover a different observable, sibling method, or receiver-state axis.
INDEPENDENT ORACLE REQUIRED: the set has already found trigger(s): java.lang.NullPointerException@org.apache.commons.lang3.StringUtils.join. A band-aid patch silences exactly these known symptoms, so a harness that only re-checks them cannot tell a real fix from a cover-up. Include at least ONE additional check that would still fire if the known symptom disappeared but a related quantity stayed wrong (see the consistency checks below).
VARIANT STRATEGY — this harness is one of a set that divides the strategies below so each is tried. USE STRATEGY (c) for THIS harness (fall back to another ONLY if it is clearly inapplicable to this patch). The patch may be a band-aid that fixed the reported instance while the SAME root cause still bites elsewhere in this region:

  (a) DIFFERENT REACHABLE FUNCTION (coverage spread). Shape the input so a different function in the region above runs / a different failure signature appears. Good when the same root-cause pattern recurs across several functions and the patch only fixed one.

  (b) CONSISTENCY CROSS-CHECK on a masked helper. A defect can leave the patched function's top-level output CORRECT because a downstream step (an iterative solve, a convergence loop, a clamp, a re-normalisation) absorbs the error — while a reachable HELPER that produces a RELATED quantity stays wrong (the unfixed root cause). Rather than guess that helper's exact value, compute the SAME quantity TWO independent ways and assert they AGREE — a check that is sound without knowing the answer. Generic patterns: a stated summary/aggregate must match the EMPIRICAL value recomputed over many items the same object produces; a reported size/count must match a manual count of the elements; a cached/precomputed value must equal a fresh recomputation; equal objects must have equal hashCodes. Use a tolerance for floating-point/statistical estimates and require enough items, so a CORRECT implementation never fires.

  (c) FLIP THE PATCHED CONDITION (overfit on the seed). The patch changed a specific line/condition. An overfitting fix often special-cases the seed input and breaks just past it. Construct inputs that make the OLD and NEW behaviour DIFFER — values at and around the boundary the changed condition tests — and check the result is still correct there.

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
ASSUME THE ADVERSARY. The patch under analysis may 'fix' the bug by simply (a) deleting the throw / bookkeeping statement, (b) adding a guard that makes the crashing branch unreachable (and with it the branch's intended behaviour), or (c) replacing the failing operation with one that silently does the wrong thing (e.g. appending instead of sorted-inserting, skipping a modification-counter update). In all three worlds NO exception ever fires and a crash-only harness passes the patch. Therefore, in addition to reproducing the ground-truth failure, your harness MUST assert at least ONE observable post-condition from the documented contract of the patched method that such a patch would violate — e.g. after inserting into an auto-sorted collection, the collection is still sorted; after a removal, an iterator over the container either throws or reflects the removal (never silently yields stale state); a branch that is supposed to set a size/flag/result observably set it. State in a comment WHICH contract guarantee you assert and WHY a throw-deleting patch would break it. A harness that only reproduces the crash is incomplete.

Prefer a post-condition you can read directly off the API after the call. Where none is observable, use ONE metamorphic relation — a relation between two related calls of the target that must hold for ANY correct implementation: compute both sides from REAL library calls on the fuzzed input, and throw if they disagree.
- Round-trip / inverse: f(g(x)) == x  (e.g. decode(encode(x)), parse(format(v)), unescape(escape(s))).
- Idempotence: f(f(x)) == f(x)  (e.g. normalise, trim, strip, canonicalise).
- Equivalent inputs: two inputs that must map to the same result do  (e.g. case-insensitive parse: f(s) == f(s.toUpperCase()); leading-zero / whitespace variants of the same number).
- Composition / split: f(a + b) relates to f(a) and f(b) consistently  (e.g. a translator/encoder applied to a concatenation equals the concatenation of the parts).
- Oracle from the input itself: when the fuzzed input is CONSTRUCTED from a known value, the result must recover it (e.g. build the canonical string for a random int n, parse it, and assert it equals n).

HYGIENE RULES — violating these fires on CORRECT patches (a false positive, the worst outcome):
- If EITHER side of a relation, or the call preceding a post-condition read, throws anything at all, the check does not apply to that input: catch it, skip the check, return normally. NEVER convert a caught exception into a violation — an exception is a rejection, not a wrong answer.
- Before asserting a relation or post-condition, cite in a comment the documented guarantee (javadoc sentence, class contract, or invariant visible in the code shown above) that makes it hold for EVERY correct implementation, including edge cases: null elements, empty inputs, duplicates, no-solution inputs. If you cannot cite one, do not assert it.
- FENCE DEGENERATE INPUTS: construct the inputs you assert on to be non-degenerate BY CONSTRUCTION — non-empty strings and collections, visible (non-blank) labels/names, at least one element where elements are iterated. Contracts are routinely silent about the empty/blank case (a correct implementation may legitimately do nothing for an empty label, return nothing for an empty collection), so a relation whose ONLY violations occur on degenerate inputs is testing unspecified behaviour and will be rejected in review. Assert on the degenerate case ONLY when the documented contract explicitly covers it — and cite that sentence.
- FENCE EXTREME MAGNITUDES the same way: cap fuzzed numeric parameters to moderate ranges by construction (as a rule of thumb, |value| <= 1_000_000 for integers that get multiplied together or fed to combinatorial/statistical formulas) unless the documented contract explicitly covers larger values. At billion-scale parameters a CORRECT implementation's double arithmetic legitimately degrades — internal overflow to NaN, rounding beyond any tolerance, log-gamma saturation — so an assertion whose only violations occur at such magnitudes accuses correct code (this exact pattern produced repeated false accusations: a probability check that sees NaN only at N near 2^31, a validation exception from a parameter range that overflowed). The bug you hunt fires at REASONABLE magnitudes too whenever the contract really is broken.
- CONDITIONAL SIDE EFFECTS ARE NOT UNCONDITIONAL. If the method performs an observable side effect (adds to a collection, increments a counter, populates a cache, sets a field) only INSIDE guards — nested `if`s on collaborator or field state, not just on the input — you may assert that side effect happened ONLY after your harness has established EVERY one of those guard conditions. A correct implementation legitimately does nothing when any guard is unmet (a null owner/collector/context, a disabled flag), so 'the effect always happens after the call' is unsound and fires on correct patches. Read the shown method body: satisfy each guard on the path to the effect, or do not assert the effect.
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
package org.apache.commons.lang3;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        // >>> YOUR CODE HERE <<<
    }
}
</skeleton>
```

</details>
<details open><summary>▸ Output (~5,761 chars)</summary>

```
package org.apache.commons.lang3;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;

public class FuzzHarness {
    public static void fuzzerTestOneInput(com.code_intelligence.jazzer.api.FuzzedDataProvider data) {
        class NullToString {
            @Override
            public String toString() {
                return null;
            }
        }

        try {
            StringUtils.join((Object[]) null, ',');
            StringUtils.join(new Object[] { new NullToString() }, '/', 0, 1);
        } catch (RuntimeException t) {
            if (t instanceof IllegalArgumentException || t instanceof NumberFormatException) {
                return;
            }
            if (t instanceof NullPointerException) {
                for (StackTraceElement frame : t.getStackTrace()) {
                    if ("org.apache.commons.lang3.StringUtils".equals(frame.getClassName())
                            && "join".equals(frame.getMethodName())) {
                        throw t;
                    }
                }
            }
            return;
        }

        int itemCount = data.consumeInt(1, 8);
        int nullIndex = data.consumeInt(0, itemCount - 1);
        String separator = data.consumeAsciiString(6);
        if (separator.length() == 0) {
            separator = "|";
        }
        if (separator.indexOf('\u0000') >= 0) {
            separator = "|";
        }

        Object[] array = new Object[itemCount];
        for (int i = 0; i < itemCount; i++) {
            if (i == nullIndex) {
                array[i] = new NullToString();
            } else {
                String s = data.consumeAsciiString(24);
                while (StringUtils.contains(s, separator)) {
                    s = data.consumeAsciiString(24);
                }
                array[i] = s;
            }
        }

        int start = data.consumeInt(0, itemCount - 1);
        int end = data.consumeInt(start + 1, itemCount);
        if (nullIndex < start || nullIndex >= end) {
            start = 0;
            end = itemCount;
        }

        String joined;
        try {
            joined = StringUtils.join(array, separator, start, end);
        } catch (RuntimeException t) {
            if (t instanceof IllegalArgumentException || t instanceof NumberFormatException) {
                return;
            }
            if (t instanceof NullPointerException) {
                for (StackTraceElement frame : t.getStackTrace()) {
                    if ("org.apache.commons.lang3.StringUtils".equals(frame.getClassName())
                            && "join".equals(frame.getMethodName())) {
                        throw t;
                    }
                }
            }
            return;
        }

        /*
         * Contract oracle: join(Object[], String, int, int) inserts the separator
         * between every pair of selected array entries.  The selected slice is
         * non-empty by construction, and all non-null rendered entries are
         * constructed not to contain the separator.  Therefore the number of
         * separator occurrences in the result must be exactly selectedItems - 1.
         * A throw-deleting or seed-special-casing patch that skips the branch for
         * the null-toString element can produce a string without the required
         * separators even when it no longer throws.
         */
        try {
            int expectedSeparators = end - start - 1;
            int actualSeparators = StringUtils.countMatches(joined, separator);
            if (actualSeparators != expectedSeparators) {
                throw new RuntimeException("[oracle:join-separator-count] metamorphic violation: separator count inputCount="
                        + itemCount + " start=" + start + " end=" + end + " sep=" + separator
                        + " lhs=" + actualSeparators + " rhs=" + expectedSeparators + " joined=" + joined);
            }

            String charSepSource = data.consumeAsciiString(3);
            char ch = charSepSource.length() == 0 ? ',' : charSepSource.charAt(0);
            Object[] boundary = new Object[] { new NullToString(), data.consumeAsciiString(16), data.consumeAsciiString(16) };
            String charJoined = StringUtils.join(boundary, ch, 0, boundary.length);
            /*
             * Contract oracle: the char-separator overload is the same operation
             * as the String-separator overload with a one-character separator.
             * This exercises the patched capacity branch with a null toString()
             * at the first element while checking an observable result relation.
             */
            String stringJoined = StringUtils.join(boundary, String.valueOf(ch), 0, boundary.length);
            if (!StringUtils.equals(charJoined, stringJoined)) {
                throw new RuntimeException("[oracle:join-char-string-boundary] metamorphic violation: equivalent one-char separator input="
                        + ch + " lhs=" + charJoined + " rhs=" + stringJoined);
            }
        } catch (RuntimeException t) {
            String msg = t.getMessage();
            if (msg != null && msg.startsWith("[oracle:")) {
                throw t;
            }
            if (t instanceof IllegalArgumentException || t instanceof NumberFormatException) {
                return;
            }
            if (t instanceof NullPointerException) {
                for (StackTraceElement frame : t.getStackTrace()) {
                    if ("org.apache.commons.lang3.StringUtils".equals(frame.getClassName())
                            && "join".equals(frame.getMethodName())) {
                        throw t;
                    }
                }
            }
        }
    }
}
```

</details>

---
## [12] ⚙️ harness-attempt · `attempt_005`
**output:** **ACCEPTED (compiles + crashes the buggy build)**
- detail: {'from_repaired_attempt': False, 'repairs_applied': [], 'repaired_source_reconstructable': True}
- trigger: java.lang.NullPointerException

---
## [13] ⚙️ corpus-seed · `attempt_001`
**output:** **18 literal-variation seeds into the patched-side fuzz corpus**
<details><summary>▸ detail (~659 chars)</summary>

- detail: {'sample': [', StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR_CHAR));\n        assertEquals(', ', StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR_CHAR));\n        assertEquals(', ', StringUtils.join(MIXED_TYPE_LIST, SEPARATOR_CHAR));\n\n        assertEquals(', ", StringUtils.join(MIXED_ARRAY_LIST, '/', 0, MIXED_ARRAY_LIST.length-1));\n        assertEquals(", ", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 1));\n        assertEquals(", ", StringUtils.join(NULL_TO_STRING_LIST,'/', 0, 1));\n        assertEquals(", ", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 2));\n        assertEquals(", ", StringUtils.join(MIXED_TYPE_LIST, '/', 1, 2));\n        assertEquals("]}

</details>

---
## [14] ⚙️ corpus-seed · `attempt_002`
**output:** **18 literal-variation seeds into the patched-side fuzz corpus**
<details><summary>▸ detail (~659 chars)</summary>

- detail: {'sample': [', StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR_CHAR));\n        assertEquals(', ', StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR_CHAR));\n        assertEquals(', ', StringUtils.join(MIXED_TYPE_LIST, SEPARATOR_CHAR));\n\n        assertEquals(', ", StringUtils.join(MIXED_ARRAY_LIST, '/', 0, MIXED_ARRAY_LIST.length-1));\n        assertEquals(", ", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 1));\n        assertEquals(", ", StringUtils.join(NULL_TO_STRING_LIST,'/', 0, 1));\n        assertEquals(", ", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 2));\n        assertEquals(", ", StringUtils.join(MIXED_TYPE_LIST, '/', 1, 2));\n        assertEquals("]}

</details>

---
## [15] ⚙️ corpus-seed · `attempt_003`
**output:** **18 literal-variation seeds into the patched-side fuzz corpus**
<details><summary>▸ detail (~659 chars)</summary>

- detail: {'sample': [', StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR_CHAR));\n        assertEquals(', ', StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR_CHAR));\n        assertEquals(', ', StringUtils.join(MIXED_TYPE_LIST, SEPARATOR_CHAR));\n\n        assertEquals(', ", StringUtils.join(MIXED_ARRAY_LIST, '/', 0, MIXED_ARRAY_LIST.length-1));\n        assertEquals(", ", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 1));\n        assertEquals(", ", StringUtils.join(NULL_TO_STRING_LIST,'/', 0, 1));\n        assertEquals(", ", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 2));\n        assertEquals(", ", StringUtils.join(MIXED_TYPE_LIST, '/', 1, 2));\n        assertEquals("]}

</details>

---
## [16] ⚙️ corpus-seed · `attempt_004`
**output:** **18 literal-variation seeds into the patched-side fuzz corpus**
<details><summary>▸ detail (~659 chars)</summary>

- detail: {'sample': [', StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR_CHAR));\n        assertEquals(', ', StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR_CHAR));\n        assertEquals(', ', StringUtils.join(MIXED_TYPE_LIST, SEPARATOR_CHAR));\n\n        assertEquals(', ", StringUtils.join(MIXED_ARRAY_LIST, '/', 0, MIXED_ARRAY_LIST.length-1));\n        assertEquals(", ", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 1));\n        assertEquals(", ", StringUtils.join(NULL_TO_STRING_LIST,'/', 0, 1));\n        assertEquals(", ", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 2));\n        assertEquals(", ", StringUtils.join(MIXED_TYPE_LIST, '/', 1, 2));\n        assertEquals("]}

</details>

---
## [17] ⚙️ corpus-seed · `attempt_005`
**output:** **18 literal-variation seeds into the patched-side fuzz corpus**
<details><summary>▸ detail (~659 chars)</summary>

- detail: {'sample': [', StringUtils.join(EMPTY_ARRAY_LIST, SEPARATOR_CHAR));\n        assertEquals(', ', StringUtils.join(MIXED_ARRAY_LIST, SEPARATOR_CHAR));\n        assertEquals(', ', StringUtils.join(MIXED_TYPE_LIST, SEPARATOR_CHAR));\n\n        assertEquals(', ", StringUtils.join(MIXED_ARRAY_LIST, '/', 0, MIXED_ARRAY_LIST.length-1));\n        assertEquals(", ", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 1));\n        assertEquals(", ", StringUtils.join(NULL_TO_STRING_LIST,'/', 0, 1));\n        assertEquals(", ", StringUtils.join(MIXED_TYPE_LIST, '/', 0, 2));\n        assertEquals(", ", StringUtils.join(MIXED_TYPE_LIST, '/', 1, 2));\n        assertEquals("]}

</details>

---
## [18] ⚙️ patched-fuzz · `attempt_001`
**output:** **quiet on patched build (no overfit signal)**

---
## [19] ⚙️ patched-fuzz · `attempt_002`
**output:** **quiet on patched build (no overfit signal)**

---
## [20] ⚙️ patched-fuzz · `attempt_003`
**output:** **quiet on patched build (no overfit signal)**

---
## [21] ⚙️ patched-fuzz · `attempt_004`
**output:** **quiet on patched build (no overfit signal)**

---
## [22] ⚙️ patched-fuzz · `attempt_005`
**output:** 
```
FIRED — [oracle:join-separator-count] metamorphic violation: separator count inputCount=8 start=0 end=8 sep= lhs=8 rhs=7 joined=ATnull
```
- reproducing_input_file: /dev/shm/k.yamaguchi/d4j-77316/checkouts/Lang_20_buggy/fuzz/attempt_005/crashes/crash-526d4aa717c2c094dbcdea6fe334a37d580c9c7e
