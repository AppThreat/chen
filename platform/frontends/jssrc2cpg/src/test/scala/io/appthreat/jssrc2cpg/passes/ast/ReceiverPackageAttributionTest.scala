package io.appthreat.jssrc2cpg.passes.ast

import io.appthreat.jssrc2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.appthreat.x2cpg.passes.taggers.{ChennaiTagsPass, EasyTagsPass}
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.PropertyNames
import io.shiftleft.semanticcpg.language.*
import overflowdb.BatchedUpdate.DiffGraphBuilder

/** Which npm package a call belongs to, going by what is known about its receiver: a type from a
  * package, a type the project declares, a type nothing is known about, or a value a container
  * hands back.
  */
class ReceiverPackageAttributionTest extends DataFlowCodeToCpgSuite:

  private val Bom = Seq(
    "lru-cache",
    "react",
    "vue",
    "vue-router",
    "svelte",
    "express",
    "finale-rest",
    "@angular/core",
    "@angular/router",
    "@tanstack/react-query"
  ).map(p => s"""{ "type": "library", "purl": "pkg:npm/${p.replace("@", "%40")}@1.0.0" }""")
      .mkString("""{ "bomFormat": "CycloneDX", "components": [""", ", ", "] }")

  /** Tags the graph after giving the calls with this code the name a typed run resolves them to:
    * the frontend the suite builds with is untyped.
    */
  private def tagged(cpg: Cpg, names: (String, String)*): Cpg =
    val diff = new DiffGraphBuilder
    names.foreach { (code, fullName) =>
      val calls = cpg.call.filter(_.code.startsWith(code)).filterNot(_.name.startsWith("<")).l
      calls should not be empty
      calls.foreach(diff.setNodeProperty(_, PropertyNames.METHOD_FULL_NAME, fullName))
    }
    overflowdb.BatchedUpdate.applyDiff(cpg.graph, diff)
    new EasyTagsPass(cpg).createAndApply()
    new ChennaiTagsPass(cpg).createAndApply()
    cpg

  /** The packages whose purls the calls with this code carry. */
  private def packagesOf(cpg: Cpg, code: String): List[String] =
    val calls = cpg.call.filter(_.code.startsWith(code)).filterNot(_.name.startsWith("<")).l
    calls should not be empty
    calls.flatMap(_.tag.name.l).filter(_.startsWith("pkg:npm/"))
        .map(_.stripPrefix("pkg:npm/").stripSuffix("@1.0.0").replace("%40", "@")).distinct.sorted

  private val LruSet  = "lru-cache:LRUCache:set"
  private val LruFile = "src/lib/cache.ts"
  private val Factories = """
    |import { LRUCache } from 'lru-cache';
    |export type Cache = LRUCache<string, string>;
    |export type CacheAgain = Cache;
    |export class Store { put(v: string) {} }
    |export type StoreAlias = Store;
    |export interface Shape { put(v: string): void }
    |export type Loop = Pool;
    |export type Pool = Loop;
    |""".stripMargin

  "a type nothing is known about" should {

      "decide nothing, whatever another file imports" in {
          val cpg = tagged(
            code(
              """
              |export class HelperMade {
              |  private cache: LRUCache;
              |  run(v: string) { this.cache.set('a', v); }
              |}
              |""".stripMargin,
              "src/helper.ts"
            ).moreCode("import { isDevMode } from '@angular/core';", "src/flags.ts")
                .moreCode("import { LRUCache } from 'lru-cache';", LruFile)
                .moreCode(Bom, "bom.json"),
            "this.cache.set" -> LruSet
          )
          packagesOf(cpg, "this.cache.set") shouldBe List("lru-cache")
      }

      "not be taken for a type of the project when its import does not declare it" in {
          val cpg = tagged(
            code(
              """
              |import type { Cache } from './lib/generated';
              |export function store(cache: Cache) { cache.set('a', 'b'); }
              |""".stripMargin,
              "src/a.ts"
            ).moreCode("export const x = 1;", "src/lib/generated.ts")
                .moreCode("import { LRUCache } from 'lru-cache';", LruFile)
                .moreCode(Bom, "bom.json"),
            "cache.set" -> LruSet
          )
          packagesOf(cpg, "cache.set") shouldBe List("lru-cache")
      }
  }

  "a type the project declares" should {

      "keep the package of the resolved name off its calls" in {
          val cpg = tagged(
            code(
              """
              |import { Store, StoreAlias, Shape } from './lib/cache';
              |class Own<T = string> { set(k: T) {} }
              |export function a(s: Store) { s.put('a'); }
              |export function b(s: StoreAlias) { s.put('b'); }
              |export function c(s: Shape) { s.put('c'); }
              |export function d(s: Own) { s.set('d'); }
              |""".stripMargin,
              "src/a.ts"
            ).moreCode(Factories, LruFile).moreCode(Bom, "bom.json"),
            "s.put" -> LruSet,
            "s.set" -> LruSet
          )
          packagesOf(cpg, "s.put") shouldBe Nil
          packagesOf(cpg, "s.set") shouldBe Nil
      }
  }

  "a type alias" should {

      "be followed to the package type it names, across files and re-exports" in {
          val cpg = tagged(
            code(
              """
              |import type { Cache, CacheAgain } from './lib/cache';
              |import { Lru, Stars } from './lib';
              |import * as lib from './lib';
              |export function a(c: Cache) { c.set('a', 'v'); }
              |export function b(c: CacheAgain) { c.set('b', 'v'); }
              |export function d(c: Lru<string, string>) { c.set('d', 'v'); }
              |export function e(c: Stars | null) { c?.set('e', 'v'); }
              |export function f(c: lib.Cache) { c.set('f', 'v'); }
              |export function g(c: import('lru-cache').LRUCache<string, string>) { c.set('g', 'v'); }
              |""".stripMargin,
              "src/a.ts"
            ).moreCode(
              """
              |export { LRUCache as Lru } from 'lru-cache';
              |export * from './deeper';
              |export * from './cache';
              |""".stripMargin,
              "src/lib/index.ts"
            ).moreCode("export type Stars = import('./cache').CacheAgain;", "src/lib/deeper.ts")
                .moreCode(Factories, LruFile).moreCode(Bom, "bom.json")
          )
          List("a", "b", "d", "e", "f", "g").foreach { k =>
              withClue(k) {
                  val dot = if k == "e" then "?." else "."
                  packagesOf(cpg, s"c${dot}set('$k'") shouldBe List("lru-cache")
              }
          }
      }

      "be found through barrels that export each other" in {
          val cpg = tagged(
            code(
              """
              |import type { Cache, Missing } from './one';
              |export function a(c: Cache) { c.set('a', 'v'); }
              |export function b(c: Missing) { c.set('b', 'v'); }
              |""".stripMargin,
              "src/a.ts"
            ).moreCode("export * from './two';", "src/one.ts")
                .moreCode(
                  "export * from './one';\nexport * from './lib/cache';",
                  "src/two.ts"
                )
                .moreCode(Factories, LruFile).moreCode(Bom, "bom.json")
          )
          packagesOf(cpg, "c.set('a'") shouldBe List("lru-cache")
          packagesOf(cpg, "c.set('b'") shouldBe Nil
      }

      "end at a cycle and decide nothing" in {
          val cpg = tagged(
            code(
              """
              |import type { Loop } from './lib/cache';
              |export function a(c: Loop) { c.set('a', 'v'); }
              |""".stripMargin,
              "src/a.ts"
            ).moreCode(Factories, LruFile).moreCode(Bom, "bom.json"),
            "c.set" -> LruSet
          )
          packagesOf(cpg, "c.set") shouldBe List("lru-cache")
      }
  }

  "an injected value" should {

      "never belong to @angular/core when its class is the project's or its type unknown" in {
          val cpg = tagged(
            code(
              """
              |import { inject } from '@angular/core';
              |import { Router } from '@angular/router';
              |import { ProjectSvc, BACKEND } from './svc';
              |export function go(x: string) {
              |  const backend = inject(BACKEND);
              |  inject(ProjectSvc).delete(x);
              |  inject(BACKEND).send(x);
              |  backend.push(x);
              |  inject(Router).navigateByUrl(x);
              |}
              |""".stripMargin,
              "src/a.ts"
            ).moreCode(
              """
              |import { InjectionToken } from '@angular/core';
              |export class ProjectSvc { delete(v: string) {} }
              |export const BACKEND = new InjectionToken('backend');
              |""".stripMargin,
              "src/svc.ts"
            ).moreCode(Bom, "bom.json"),
            "inject(ProjectSvc).delete" -> "@angular/core:inject:<returnValue>:delete",
            "inject(BACKEND).send"      -> "@angular/core:inject:<returnValue>:send",
            "backend.push"              -> "@angular/core:inject:<returnValue>:push"
          )
          packagesOf(cpg, "inject(ProjectSvc).delete") shouldBe Nil
          packagesOf(cpg, "inject(BACKEND).send") shouldBe Nil
          packagesOf(cpg, "backend.push") shouldBe Nil
          packagesOf(cpg, "inject(Router).navigateByUrl") shouldBe List("@angular/router")
      }

      "not be read as Angular's when `inject` comes from elsewhere" in {
          val cpg = tagged(
            code(
              """
              |import { inject } from 'vue';
              |import { Router } from '@angular/router';
              |export function go(x: string) { inject(Router).navigateByUrl(x); }
              |""".stripMargin,
              "src/a.ts"
            ).moreCode(Bom, "bom.json")
          )
          packagesOf(cpg, "inject(Router).navigateByUrl") shouldBe Nil
      }
  }

  "a value a container hands back" should {

      "not belong to the framework that handed it back" in {
          val cpg = tagged(
            code(
              """
              |import React, { useContext, useRef, useState, useMemo } from 'react';
              |import { Ctx, makeStore } from './store';
              |export function App(v: string) {
              |  const direct = useContext(Ctx);
              |  const ref = useRef(makeStore());
              |  const [held] = useState(() => makeStore());
              |  const memo = useMemo(() => makeStore(), []);
              |  const spaced = React.useContext(Ctx);
              |  direct.put(v);
              |  ref.current.put(v);
              |  held.put(v);
              |  memo!.put(v);
              |  spaced.put(v);
              |}
              |""".stripMargin,
              "src/a.ts"
            ).moreCode(
              """
              |import { inject, shallowRef } from 'vue';
              |import { getContext } from 'svelte';
              |export function go(v: string) {
              |  const injected = inject('key');
              |  const shallow = shallowRef(new Map());
              |  const context = getContext('key');
              |  injected.put(v);
              |  shallow.value.put(v);
              |  context.put(v);
              |}
              |""".stripMargin,
              "src/b.ts"
            ).moreCode(Bom, "bom.json"),
            "direct.put" -> "react:useContext:<returnValue>:put"
          )
          List(
            "direct.put",
            "ref.current.put",
            "held.put",
            "memo!.put",
            "spaced.put",
            "injected.put",
            "shallow.value.put",
            "context.put"
          ).foreach(c => withClue(c)(packagesOf(cpg, c) shouldBe Nil))
      }

      "belong to the package its resolved name or type names" in {
          val cpg = tagged(
            code(
              """
              |import { useContext } from 'react';
              |import type { Cache } from './lib/cache';
              |import { Ctx } from './store';
              |export function App(v: string) {
              |  const named = useContext(Ctx);
              |  named.set('a', v);
              |}
              |export function typed(c: Cache) { c.set('b', 'v'); }
              |""".stripMargin,
              "src/a.ts"
            ).moreCode(Factories, LruFile).moreCode(Bom, "bom.json"),
            "named.set" -> LruSet
          )
          packagesOf(cpg, "named.set") shouldBe List("lru-cache")
          packagesOf(cpg, "c.set") shouldBe List("lru-cache")
      }

      "leave the handles the same packages make themselves" in {
          val cpg = tagged(code(
            """
            |import { useRouter } from 'vue-router';
            |import { writable } from 'svelte/store';
            |import { useMutation } from '@tanstack/react-query';
            |export function go(v: string) {
            |  const router = useRouter();
            |  const text = writable('');
            |  const mutation = useMutation();
            |  router.push(v);
            |  text.set(v);
            |  mutation.mutate(v);
            |}
            |""".stripMargin,
            "src/a.ts"
          ).moreCode(Bom, "bom.json"))
          packagesOf(cpg, "router.push") shouldBe List("vue-router")
          packagesOf(cpg, "text.set") shouldBe List("svelte")
          packagesOf(cpg, "mutation.mutate") shouldBe List("@tanstack/react-query")
      }

      "not give its package to a member read made a sink" in {
          val cpg = tagged(code(
            """
            |import { useContext } from 'react';
            |import * as finale from 'finale-rest';
            |import { Ctx, model } from './store';
            |export function a() {
            |  const held = useContext(Ctx);
            |  held.create.send.before(() => 1);
            |}
            |export function b(server: any) {
            |  const made = finale.resource(server, { model });
            |  made.create.send.before(() => 2);
            |}
            |""".stripMargin,
            "server.ts"
          ).moreCode(Bom, "bom.json"))
          val reads = cpg.call.codeExact("held.create.send", "made.create.send").l
          reads.map(_.code).toSet shouldBe Set("held.create.send", "made.create.send")
          def tagsOf(code: String) = reads.filter(_.code == code).flatMap(_.tag.name.l)
          tagsOf("held.create.send").filter(_.startsWith("pkg:")) shouldBe Nil
          tagsOf("made.create.send") should contain("pkg:npm/finale-rest@1.0.0")
      }
  }

  "a service call" should {

      "resolve only for a type the project declares" in {
          val cpg = tagged(code(
            """
            |import { Component } from '@angular/core';
            |import { Known } from '../known';
            |import { Ghost } from '../nothing';
            |export class A {
            |  constructor(private known: Known, private ghost: Ghost) {}
            |  run(x: string) { this.known.fetch(x); this.ghost.load(x); }
            |}
            |""".stripMargin,
            "src/app/a.ts"
          ).moreCode("export class Known { fetch(x: string) {} }", "src/known.ts")
              .moreCode("export const x = 1;", "src/nothing.ts")
              .moreCode("export class Ghost { load(x: string) {} }", "src/ghost.ts"))
          cpg.call.nameExact("fetch").callee(using NoResolve).fullName.l should contain(
            "src/known.ts::program:Known:fetch"
          )
          cpg.call.nameExact("load").callee(using NoResolve).fullName.l should not contain
              "src/ghost.ts::program:Ghost:load"
      }
  }

  "an inherited member" should {

      "be one a call makes on something, not a bare call" in {
          val cpg = tagged(
            code(
              """
              |import type { Request } from 'express';
              |export class WithUser extends Request {}
              |export function guard(req: WithUser, next: () => void) { next(); req.header('a'); }
              |""".stripMargin,
              "src/a.ts"
            ).moreCode(Bom, "bom.json"),
            "next()"     -> "src/a.ts::program:WithUser:next",
            "req.header" -> "src/a.ts::program:WithUser:header"
          )
          packagesOf(cpg, "next()") shouldBe Nil
          packagesOf(cpg, "req.header") shouldBe List("express")
      }
  }
end ReceiverPackageAttributionTest
