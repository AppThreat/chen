package io.appthreat.c2cpg.passes

import io.appthreat.c2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.appthreat.x2cpg.passes.taggers.{
    AllocationStatePass,
    ExtentPass,
    GuardPass,
    MemoryApiPass,
    MemorySafetyFindingPass,
    ValueOriginPass
}
import io.shiftleft.semanticcpg.language.*

/** MS-NULL-001: NULL pointer dereference over the nullable-return facts. Every positive mirrors a
  * classic CWE-476 shape or a real-world site (imfdec.c:258's library-return NULL handed straight
  * to a reader); every negative is the checked variant.
  */
class NullDerefRuleTests extends DataFlowCodeToCpgSuite:

  private val cpg = code(
    """
    |#include <stdlib.h>
    |#include <stdio.h>
    |#include <string.h>
    |
    |struct node { struct node *next; int v; };
    |
    |/* the CWE-476 unchecked malloc: the producer may return NULL */
    |void bad_unchecked_malloc(size_t n)
    |{
    |    char *p = (char *)malloc(16);
    |    p[0] = 'a';
    |    free(p);
    |}
    |
    |/* its good pair: the guard narrows before the use */
    |void good_checked_malloc(size_t n)
    |{
    |    char *p = (char *)malloc(16);
    |    if (p == NULL) return;
    |    p[0] = 'a';
    |    free(p);
    |}
    |
    |/* the CWE-476 check-after-use: strlen reads s, the guard admits it, one line later */
    |size_t bad_check_after_use(char *s)
    |{
    |    size_t n = strlen(s);
    |    if (s == NULL) return 0;
    |    return n;
    |}
    |
    |/* the checked-before-use form of the same function */
    |size_t good_check_before_use(char *s)
    |{
    |    if (s == NULL) return 0;
    |    return strlen(s);
    |}
    |
    |/* the use gives the variable the value that the guard is about */
    |const char *good_check_of_the_next_value(const char *s)
    |{
    |    s = strchr(s, ',');
    |    if (s == NULL) return 0;
    |    return s + 1;
    |}
    |
    |const char *good_check_of_a_value_on_two_lines(const char *s)
    |{
    |    s =
    |        strchr(s, ',');
    |    if (s == NULL) return 0;
    |    return s + 1;
    |}
    |
    |/* the value comes before the use on the same line */
    |size_t bad_check_after_assignment_and_use(char *q)
    |{
    |    char *s; size_t n;
    |    s = q; n = strlen(s);
    |    if (s == NULL) return 0;
    |    return n;
    |}
    |
    |/* a check or a use only a branch a constant condition rules out reaches is on no path */
    |size_t good_dead_check_after_use(char *s)
    |{
    |    size_t n = strlen(s);
    |    if (0) { if (s == NULL) return 0; }
    |    return n;
    |}
    |size_t good_dead_use_before_check(char *s)
    |{
    |    size_t n = 0;
    |    if (0) { n = strlen(s); }
    |    if (s == NULL) return 0;
    |    return n;
    |}
    |
    |/* the CWE-476 chained unvalidated parameter (the hypothesis tier) */
    |void bad_chained(struct node *head)
    |{
    |    printf("%d\n", head->next->v);
    |}
    |
    |/* the strchr family: nullable return, no-match NULL */
    |char *bad_unchecked_strchr(const char *s, int c)
    |{
    |    char *hit = strchr(s, c);
    |    return strdup(hit);
    |}
    |
    |char *good_checked_strchr(const char *s, int c)
    |{
    |    char *hit = strchr(s, c);
    |    if (!hit) return NULL;
    |    return strdup(hit);
    |}
    |
    |/* writing through an unchecked allocation at an inventoried mem-dst
    |   position IS a dereference - the role the inventory states, not a blanket
    |   "any argument of a memory call" */
    |void bad_memcpy_unchecked(size_t n)
    |{
    |    char *dst = (char *)malloc(16);
    |    memcpy(dst, "x", 1);
    |    free(dst);
    |}
    |
    |/* the length argument of a copy is not a dereference - it is an integer.
    |   The dst is checked here, so nothing may fire */
    |void good_memcpy_checked_len(const char *src, size_t n)
    |{
    |    char *dst = (char *)malloc(16);
    |    if (dst == NULL) return;
    |    memcpy(dst, src, n);
    |    free(dst);
    |}
    |
    |#define MAP_FAILED ((void *) -1)
    |void *mmap(void *addr, size_t len, int prot, int flags, int fd, long off);
    |int munmap(void *addr, size_t len);
    |
    |/* mmap fails with MAP_FAILED, not NULL: this is its checked form */
    |int good_mmap_checked(int fd, size_t n)
    |{
    |    char *p = (char *)mmap(0, n, 1, 2, fd, 0);
    |    if (p == MAP_FAILED) return -1;
    |    p[0] = 'a';
    |    return munmap(p, n);
    |}
    |""".stripMargin,
    "null_deref.c"
  )

  new MemoryApiPass(cpg).createAndApply()
  new ExtentPass(cpg).createAndApply()
  new GuardPass(cpg).createAndApply()
  new ValueOriginPass(cpg).createAndApply()
  new AllocationStatePass(cpg).createAndApply()
  new MemorySafetyFindingPass(cpg).createAndApply()

  /** (rule id, line) pairs found on any expression of the method. */
  private def findingsIn(method: String): Set[(String, Int)] =
      cpg.method
          .name(method)
          .ast
          .collectAll[io.shiftleft.codepropertygraph.generated.nodes.Expression]
          .filter(_.tag.name("ms-finding").l.nonEmpty)
          .flatMap(a =>
              a.tag.name("ms-finding").value.l.map(v =>
                  (v, a.lineNumber.map(_.toInt).getOrElse(-1))
              )
          )
          .l
          .toSet

  "MS-NULL-001" should:

    "fire on an unchecked allocation result (CWE-476)" in {
        findingsIn("bad_unchecked_malloc").map(_._1) shouldBe Set("MS-NULL-001")
    }

    "stay silent when a guard narrows the allocation before the use" in {
        findingsIn("good_checked_malloc") shouldBe empty
    }

    "fire when the author's null check comes after the use" in {
        findingsIn("bad_check_after_use").map(_._1) shouldBe Set("MS-NULL-001")
    }

    "stay silent when the same check precedes the use" in {
        findingsIn("good_check_before_use") shouldBe empty
    }

    "stay silent when the use itself gives the variable the value that is checked" in {
        findingsIn("good_check_of_the_next_value") shouldBe empty
        findingsIn("good_check_of_a_value_on_two_lines") shouldBe empty
    }

    "fire when the value is given before the use on the same line" in {
        findingsIn("bad_check_after_assignment_and_use").map(_._1) shouldBe Set("MS-NULL-001")
    }

    "stay silent when the late check or the early use is on a branch a constant condition rules out" in {
        findingsIn("good_dead_check_after_use") shouldBe empty
        findingsIn("good_dead_use_before_check") shouldBe empty
    }

    "fire on the unvalidated parameter deref at the low tier (the CWE-476 chained shape)" in {
        val found = findingsIn("bad_chained")
        found.map(_._1) shouldBe Set("MS-NULL-001")
        // the hypothesis arm carries its own confidence, SCOPED to its rule
        val rule = MemorySafetyFindingPass.rules(MemorySafetyFindingPass.RuleNullDeref)
        cpg.method
            .name("bad_chained")
            .ast
            .collectAll[io.shiftleft.codepropertygraph.generated.nodes.Expression]
            .filter(_.tag.name("ms-finding").l.nonEmpty)
            .forall(n =>
                n.tag.name("ms-confidence").value.l.contains("MS-NULL-001=low") &&
                    MemorySafetyFindingPass.confidenceOf(n, rule) == "low"
            ) shouldBe true
    }

    "fire on an unchecked strchr result" in {
        findingsIn("bad_unchecked_strchr").map(_._1) shouldBe Set("MS-NULL-001")
    }

    "stay silent when the strchr result is guarded" in {
        findingsIn("good_checked_strchr") shouldBe empty
    }

    "fire on a write through an unchecked allocation at a mem-dst position" in {
        findingsIn("bad_memcpy_unchecked").map(_._1) shouldBe Set("MS-NULL-001")
    }

    "stay silent when only the copy's length is handed unchecked" in {
        // MS-BOUND-002 may still ask its own question about the caller-controlled length
        // (the function is externally reachable); the NULL rule must not fire on it
        findingsIn("good_memcpy_checked_len") should not contain "MS-NULL-001"
    }

    "stay silent on an mmap result checked against MAP_FAILED, mmap's failure value" in {
        findingsIn("good_mmap_checked").map(_._1) should not contain "MS-NULL-001"
    }
end NullDerefRuleTests
