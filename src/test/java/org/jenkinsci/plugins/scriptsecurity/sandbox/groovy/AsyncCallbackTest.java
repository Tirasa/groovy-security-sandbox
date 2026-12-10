/*
 * Copyright 2025 Tirasa
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
package org.jenkinsci.plugins.scriptsecurity.sandbox.groovy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import groovy.lang.GroovyShell;
import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ForkJoinPool;
import org.codehaus.groovy.control.CompilerConfiguration;
import org.jenkinsci.plugins.scriptsecurity.sandbox.blacklists.Blacklist;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.kohsuke.groovy.sandbox.SandboxTransformer;

class AsyncCallbackTest {

    private static final String BLACKLIST = "method java.io.File delete";

    private SandboxInterceptor interceptor;

    @BeforeAll
    static void warmUpCommonPool() throws Exception {
        // Create the common pool workers before any interceptor is registered, so that they do not
        // inherit it and the tests actually verify the callback wrapping.
        ForkJoinPool.commonPool().submit(() -> {
        }).get();
    }

    @BeforeEach
    void setUp() throws Exception {
        interceptor = new SandboxInterceptor(new Blacklist(new StringReader(BLACKLIST)));
        interceptor.register();
    }

    @AfterEach
    void tearDown() {
        interceptor.unregister();
    }

    @Test
    void testSynchronousDeleteIsBlocked() throws Exception {
        Path file = Files.createTempFile("sandbox-sync", ".tmp");
        try {
            assertThrows(SecurityException.class, () -> evaluate("f.delete()", file));
            assertTrue(Files.exists(file));
        } finally {
            Files.deleteIfExists(file);
        }
    }

    @Test
    void testCompletionStageCallbackIsSandboxed() throws Exception {
        Path file = Files.createTempFile("sandbox-async-stage", ".tmp");
        try {
            ExecutionException failure = assertThrows(ExecutionException.class, () -> evaluate(
                    "return java.util.concurrent.CompletableFuture.supplyAsync({ f.delete() }).get()", file));
            assertTrue(failure.getCause() instanceof SecurityException);
            assertTrue(Files.exists(file));
        } finally {
            Files.deleteIfExists(file);
        }
    }

    @Test
    void testParallelStreamCallbacksAreSandboxed() throws Exception {
        Path file = Files.createTempFile("sandbox-async-stream", ".tmp");
        try {
            try {
                evaluate("[1, 2, 3, 4].parallelStream().forEach { f.delete() }", file);
            } catch (Exception expected) {
                // the failure can be reported on the caller thread or swallowed by the pool
            }
            assertTrue(Files.exists(file));
        } finally {
            Files.deleteIfExists(file);
        }
    }

    @Test
    void testParallelCollectorCallbacksAreSandboxed() throws Exception {
        Path file = Files.createTempFile("sandbox-async-collector", ".tmp");
        try {
            try {
                evaluate("[1, 2, 3, 4].parallelStream().collect("
                        + "java.util.stream.Collectors.mapping({ f.delete(); it }, "
                        + "java.util.stream.Collectors.toList()))", file);
            } catch (Exception expected) {
                // the failure can be reported on the caller thread or swallowed by the pool
            }
            assertTrue(Files.exists(file));
        } finally {
            Files.deleteIfExists(file);
        }
    }

    @Test
    void testStreamFactoryCallbacksAreSandboxed() throws Exception {
        Path file = Files.createTempFile("sandbox-async-generate", ".tmp");
        try {
            try {
                evaluate("java.util.stream.Stream.generate({ f.delete(); 'x' })"
                        + ".parallel().limit(2).forEach { }", file);
            } catch (Exception expected) {
                // the failure can be reported on the caller thread or swallowed by the pool
            }
            assertTrue(Files.exists(file));
        } finally {
            Files.deleteIfExists(file);
        }
    }

    @Test
    void testForkJoinTaskCallbacksAreSandboxed() throws Exception {
        Path file = Files.createTempFile("sandbox-async-forkjoin", ".tmp");
        try {
            try {
                evaluate("def task = java.util.concurrent.ForkJoinTask.adapt("
                        + "{ f.delete() } as Runnable)\n"
                        + "task.fork().join()", file);
            } catch (Exception expected) {
                // the failure can be reported on the caller thread or swallowed by the pool
            }
            assertTrue(Files.exists(file));
        } finally {
            Files.deleteIfExists(file);
        }
    }

    @Test
    void testExecutorCompletionServiceCallbacksAreSandboxed() throws Exception {
        ExecutorService executor = Executors.newSingleThreadExecutor();
        executor.submit(() -> {
        }).get();
        Path file = Files.createTempFile("sandbox-async-completion", ".tmp");
        try {
            ExecutionException failure = assertThrows(ExecutionException.class, () -> evaluate(
                    "def service = new java.util.concurrent.ExecutorCompletionService(exec)\n"
                    + "service.submit({ f.delete() } as java.util.concurrent.Callable).get()",
                    file, Map.of("exec", executor)));
            assertTrue(failure.getCause() instanceof SecurityException);
            assertTrue(Files.exists(file));
        } finally {
            Files.deleteIfExists(file);
            executor.shutdownNow();
        }
    }

    @Test
    void testVirtualThreadCallbacksAreSandboxed() throws Exception {
        Path file = Files.createTempFile("sandbox-async-virtual", ".tmp");
        try {
            evaluate("Thread.ofVirtual().inheritInheritableThreadLocals(false)"
                    + ".start({ try { f.delete() } catch (Throwable ignored) { } } as Runnable).join()", file);
            assertTrue(Files.exists(file));
        } finally {
            Files.deleteIfExists(file);
        }
    }

    @Test
    void testAsyncCallbacksStillWork() throws Exception {
        Path file = Files.createTempFile("sandbox-async-benign", ".tmp");
        try {
            assertEquals(42, evaluate(
                    "return java.util.concurrent.CompletableFuture.supplyAsync({ 40 + 2 }).get()", file));
            assertEquals("[2, 4, 6, 8]",
                    evaluate("[1, 2, 3, 4].parallelStream().map { it * 2 }.toList()", file).toString());
        } finally {
            Files.deleteIfExists(file);
        }
    }

    private Object evaluate(final String script, final Path file) {
        return evaluate(script, file, Map.of());
    }

    private Object evaluate(final String script, final Path file, final Map<String, Object> variables) {
        CompilerConfiguration configuration = new CompilerConfiguration();
        configuration.addCompilationCustomizers(new SandboxTransformer());
        GroovyShell shell = new GroovyShell(getClass().getClassLoader(), configuration);
        shell.setVariable("f", file.toFile());
        variables.forEach(shell::setVariable);
        return shell.evaluate(script);
    }
}
