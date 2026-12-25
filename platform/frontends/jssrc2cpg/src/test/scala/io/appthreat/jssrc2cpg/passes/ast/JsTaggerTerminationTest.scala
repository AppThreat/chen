package io.appthreat.jssrc2cpg.passes.ast

import io.appthreat.jssrc2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.appthreat.x2cpg.passes.taggers.{ChennaiTagsPass, EasyTagsPass}
import io.appthreat.x2cpg.passes.taggers.js.{DataLinkBridge, JsShapes, JsStats, JsValues}
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.Expression
import io.shiftleft.semanticcpg.language.*

/** The taggers follow values through assignments, returns and calls, which can lead back to where
  * they started. Every such walk ends, and does not repeat what it has already followed.
  */
class JsTaggerTerminationTest extends DataFlowCodeToCpgSuite:

  private def tagged(cpg: Cpg): Cpg =
    new EasyTagsPass(cpg).createAndApply()
    new ChennaiTagsPass(cpg).createAndApply()
    cpg

  private def sanitisedNames(cpg: Cpg): Set[String] =
      cpg.tag.name("sanitizer").identifier.name.toSet

  private def assigned(cpg: Cpg, name: String): Expression =
      cpg.call.nameExact(Operators.assignment)
          .filter(_.argument(1).code == name).argument(2).head

  "A guard over a URL made from the variable it is assigned to" should {
      "cover that variable, where the name is a parameter" in {
          val cpg = tagged(code(
            """
          |export function go(url, other) {
          |  url = new URL(url, location);
          |  if (url.origin !== location.origin) return;
          |  location.href = url.href + other;
          |}
          |""".stripMargin,
            "go.js"
          ))
          sanitisedNames(cpg) shouldBe Set("url")
      }

      "cover that variable, where the name is imported and normalised first" in {
          val cpg = tagged(code(
            """
          |import { url, other } from './state';
          |export function go() {
          |  url = new URL(url.trim(), location);
          |  if (url.origin !== location.origin) return;
          |  location.href = url.href + other;
          |}
          |""".stripMargin,
            "go.js"
          ))
          sanitisedNames(cpg) shouldBe Set("url")
      }

      "end where two variables are URLs of each other" in {
          val cpg = tagged(code(
            """
          |export function go(c) {
          |  let a;
          |  let b;
          |  a = new URL(b.origin);
          |  b = new URL(String(a));
          |  if (a.origin !== location.origin) return;
          |  location.href = a.href + b.href + c;
          |}
          |""".stripMargin,
            "go.js"
          ))
          sanitisedNames(cpg) shouldBe Set("a", "b")
      }
  }

  "A guard held in a variable that is narrowed again and again" should {
      "visit each use of it once" in {
          val narrowing = (1 to 10).map(i => s"  ok = ok && flag$i;").mkString("\n")
          val cpg = code(
            s"""
          |const LIST = ["a", "b"];
          |export function go(value, other) {
          |  let ok = LIST.includes(value);
          |$narrowing
          |  if (ok) { location.href = value + other; }
          |}
          |""".stripMargin,
            "go.js"
          )
          JsStats.reset()
          tagged(cpg)
          JsStats.get("visit.guardRegions") should be < 200L
          sanitisedNames(cpg) shouldBe Set("value")
      }
  }

  "A predicate that calls a predicate" should {
      "mean the same whichever caller is read first" in {
          val cpg = tagged(code(
            """
          |export function first(a) { if (!isA(a)) return; location.href = a; }
          |export function second(b) { if (!isB(b)) return; location.href = b; }
          |export function isA(x) { return isB(x); }
          |export function isB(x) { return isC(x); }
          |export function isC(x) { return /^[a-z]+$/.test(x); }
          |""".stripMargin,
            "go.js"
          ))
          // two predicates are followed: isB through isC, but not isA through both
          sanitisedNames(cpg) should contain("b")
          sanitisedNames(cpg) should not contain "a"
      }

      "end where predicates call each other" in {
          val cpg = tagged(code(
            """
          |export function isA(x) { return isB(x); }
          |export function isB(x) { return isA(x); }
          |export function isC(x) { return isC(x) && /^[a-z]+$/.test(x); }
          |export function go(a, c) {
          |  if (!isA(a)) return;
          |  if (!isC(c)) return;
          |  location.href = a + c;
          |}
          |""".stripMargin,
            "go.js"
          ))
          sanitisedNames(cpg) should contain("c")
          sanitisedNames(cpg) should not contain "a"
      }
  }

  "Consumers of observables that combine each other" should {
      "expand each producer once for each depth it is reached at" in {
          val names = (1 to 12).map(i => s"b$i")
          val cpg = code(
            s"""
          |export function load() {
          |  const a = merge(${names.mkString(", ")});
          |${names.map(n => s"  const $n = merge(a);").mkString("\n")}
          |  a.subscribe(value => value);
          |}
          |""".stripMargin,
            "load.js"
          )
          JsStats.reset()
          val params = JsValues.consumersOf(assigned(cpg, "a"))
          params.map(_.name) shouldBe List("value")
          JsStats.get("visit.consumers") should be < 100L
      }
  }

  "A value that may be itself" should {
      "be followed once under each path" in {
          val cpg = code(
            """
          |export function pick(p, q, r) {
          |  const x = p ? x : q ? x : r ? x : { k: "kept" };
          |  const y = p ? { k: "one" } : { k: "two" };
          |  return [x, y];
          |}
          |""".stripMargin,
            "pick.js"
          )
          val values = DataLinkBridge.valueAt(assigned(cpg, "x"), List("k"))
          values.map(_.code) should contain("\"kept\"")
          values.size should be <= 4
          DataLinkBridge.valueAt(assigned(cpg, "y"), List("k")).map(_.code) shouldBe
              List("\"one\"", "\"two\"")
      }
  }

  "A variable named like a temporary of the frontend" should {
      def call(cpg: Cpg) = cpg.call.nameExact("foo").head

      "be its own value where two are assigned from each other" in {
          val cpg = tagged(code(
            """
          |export function f() { var _tmp_1; var _tmp_2; _tmp_1 = _tmp_2; _tmp_2 = _tmp_1; _tmp_1.foo(); }
          |""".stripMargin,
            "a.js"
          ))
          JsShapes.receiverOf(call(cpg)).map(_.code) shouldBe Some("_tmp_1")
          JsShapes.memberPath(call(cpg).receiver.head) shouldBe Some(List("_tmp_1", "foo"))
      }

      "end where it is assigned from its own field" in {
          val cpg = tagged(code(
            """
          |import x from 'x';
          |export function f() { var _tmp_0 = x; _tmp_0 = _tmp_0.next; _tmp_0.foo(); }
          |""".stripMargin,
            "b.js"
          ))
          JsShapes.receiverOf(call(cpg)).map(_.code) shouldBe Some("_tmp_0.next")
          JsShapes.memberPath(call(cpg).receiver.head) shouldBe
              Some(List("_tmp_0", "next", "foo"))
      }

      "end where two are assigned from fields of each other" in {
          val cpg = tagged(code(
            """
          |export function f() { var _tmp_1; var _tmp_2; _tmp_1 = _tmp_2.a; _tmp_2 = _tmp_1.b; _tmp_1.foo(); }
          |""".stripMargin,
            "c.js"
          ))
          JsShapes.receiverOf(call(cpg)).map(_.code) shouldBe Some("_tmp_2.a")
          JsShapes.memberPath(call(cpg).receiver.head) shouldBe
              Some(List("_tmp_1", "b", "a", "foo"))
      }
  }

  "A temporary of the frontend" should {
      "be looked through to the expression it holds" in {
          val cpg = code(
            """
          |export function f(a) { a.b.c().d.foo(); a.e().foo2(); }
          |""".stripMargin,
            "d.js"
          )
          val chained = cpg.call.nameExact("foo").head
          JsShapes.receiverOf(chained).map(_.code).exists(_.startsWith("_tmp_")) shouldBe false
          JsShapes.memberPath(chained.receiver.head) shouldBe None
          val direct = cpg.call.nameExact("foo2").head
          JsShapes.receiverOf(direct).map(_.code) shouldBe Some("a.e()")
      }
  }

  "Code whose values lead back to themselves" should {
      "be tagged to the end" in {
          val cpg = tagged(code(
            """
          |import { useSecond } from './second';
          |export const useFirst = defineStore('first', () => {
          |  const second = useSecond();
          |  return { a: second.b };
          |});
          |""".stripMargin,
            "src/first.js"
          ).moreCode(
            """
          |import { useFirst } from './first';
          |export const useSecond = defineStore('second', () => {
          |  const first = useFirst();
          |  return { b: first.a };
          |});
          |""".stripMargin,
            "src/second.js"
          ).moreCode(
            """
          |import B from './b';
          |export default function A({ v }) { return <B v={v} />; }
          |""".stripMargin,
            "src/a.jsx"
          ).moreCode(
            """
          |import A from './a';
          |export default function B({ v }) { return <A v={v} />; }
          |""".stripMargin,
            "src/b.jsx"
          ).moreCode(
            """
          |import { from, forkJoin, of } from 'rxjs';
          |export function loop(x, y, handlers) {
          |  x = x;
          |  x = x.trim();
          |  x = x || y;
          |  let a = b;
          |  let b = a;
          |  a.value = b;
          |  b.value = a;
          |  let p;
          |  p = p.then((v) => v);
          |  let o;
          |  o = o.pipe(switchMap(() => o), map((v) => v));
          |  o.subscribe((v) => loop(v, o, handlers));
          |  let s;
          |  s = from(s);
          |  s = forkJoin([s, s]);
          |  s.subscribe((v) => v);
          |  handlers = new Map();
          |  handlers.set('loop', loop);
          |  const h = handlers.get('loop') || h;
          |  h(x, y, handlers);
          |  const $el = $el.find(x);
          |  $el.html(y);
          |  location.href = a.value + p + s + new URL(x, x);
          |}
          |export function useA() { const v = useB(); return { v: v.v }; }
          |export function useB() { const v = useA(); return { v: v.v }; }
          |export const run = () => { const { v } = useA(); document.body.innerHTML = v; };
          |""".stripMargin,
            "src/loop.js"
          ))
          cpg.tag.name("framework-output").l should not be empty
      }
  }
  "An Angular route or service read through a variable assigned from itself" should {
      "end" in {
          val cpg = tagged(code(
            """
          |import { Component } from '@angular/core';
          |import { ActivatedRoute } from '@angular/router';
          |@Component({ selector: 'a', template: '' })
          |export class A {
          |  constructor(private route: ActivatedRoute) {}
          |  read(_tmp_9: any, _tmp_8: any) {
          |    _tmp_9 = _tmp_9.parent;
          |    _tmp_8 = _tmp_8 as ActivatedRoute;
          |    _tmp_8.snapshot.queryParams;
          |    _tmp_9.snapshot.queryParams;
          |    return this.route.parent.snapshot.queryParams['q'];
          |  }
          |}
          |""".stripMargin,
            "a.component.ts"
          ))
          cpg.tag.name("framework-input").call.code.toSet should contain(
            "this.route.parent.snapshot.queryParams"
          )
      }
  }

  "A request behind an observable that several operators switch to" should {
      "be followed once for each observable" in {
          val streams = (1 to 6).map(i =>
              s"const s$i = s${i - 1}.pipe(" +
                  (1 to 12).map(_ => s"switchMap(() => s${i - 1})").mkString(", ") + ");"
          ).mkString("\n    ")
          val cpg = code(
            s"""
          |import { Injectable } from '@angular/core';
          |import { HttpClient } from '@angular/common/http';
          |import { switchMap } from 'rxjs';
          |@Injectable()
          |export class Api {
          |  constructor(private http: HttpClient) {}
          |  load() {
          |    const s0 = this.http.get('/x');
          |    $streams
          |    return s6;
          |  }
          |}
          |""".stripMargin,
            "api.ts"
          )
          val started = System.nanoTime()
          tagged(cpg)
          (System.nanoTime() - started) / 1000000000L should be < 20L
      }
  }
end JsTaggerTerminationTest
