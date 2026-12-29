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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

import groovy.lang.GroovyClassLoader;
import java.lang.reflect.Method;
import org.codehaus.groovy.control.CompilerConfiguration;
import org.jenkinsci.plugins.scriptsecurity.sandbox.whitelists.StaticWhitelist;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

class CastCheckingSandboxTransformerTest {

    private SandboxInterceptor interceptor;

    @AfterEach
    void tearDown() {
        if (interceptor != null) {
            interceptor.unregister();
        }
    }

    private Class<?> compile(final String source) {
        CompilerConfiguration configuration = new CompilerConfiguration();
        configuration.addCompilationCustomizers(new CastCheckingSandboxTransformer());
        return new GroovyClassLoader(getClass().getClassLoader(), configuration).
                parseClass(source, "CastCheckingTest.groovy");
    }

    private void register(final String... whitelist) throws Exception {
        interceptor = new SandboxInterceptor(new StaticWhitelist(whitelist));
        interceptor.register();
    }

    private static void assertSandboxRejected(final Executable executable) {
        Throwable thrown = assertThrows(Throwable.class, executable);
        Throwable root = thrown;
        while (root.getCause() != null) {
            root = root.getCause();
        }
        if (!(root instanceof SecurityException)) {
            throw new AssertionError("Expected a sandbox rejection, got: " + root, thrown);
        }
    }

    @Test
    void fieldInitializerImplicitCastIsChecked() throws Exception {
        Class<?> clazz = compile("""
                class FieldCast {
                    java.io.File file = ['/tmp']
                }
                """);
        register();

        assertSandboxRejected(() -> clazz.getDeclaredConstructor().newInstance());
    }

    @Test
    void assignmentImplicitCastIsChecked() throws Exception {
        Class<?> clazz = compile("""
                class AssignmentCast {
                    void run() {
                        java.io.File file = null
                        file = ['/tmp']
                    }
                }
                """);
        register();
        Object instance = clazz.getDeclaredConstructor().newInstance();

        assertSandboxRejected(() -> clazz.getMethod("run").invoke(instance));
    }

    @Test
    void explicitReturnImplicitCastIsChecked() throws Exception {
        Class<?> clazz = compile("""
                class ExplicitReturnCast {
                    java.io.File run() {
                        return ['/tmp']
                    }
                }
                """);
        register();
        Object instance = clazz.getDeclaredConstructor().newInstance();

        assertSandboxRejected(() -> clazz.getMethod("run").invoke(instance));
    }

    @Test
    void implicitReturnImplicitCastIsChecked() throws Exception {
        Class<?> clazz = compile("""
                class ImplicitReturnCast {
                    java.io.File run() {
                        ['/tmp']
                    }
                }
                """);
        register();
        Object instance = clazz.getDeclaredConstructor().newInstance();

        assertSandboxRejected(() -> clazz.getMethod("run").invoke(instance));
    }

    @Test
    void defaultParameterImplicitCastIsChecked() throws Exception {
        Class<?> clazz = compile("""
                class DefaultParameterCast {
                    void run(java.io.File file = ['/tmp']) {
                    }
                }
                """);
        register();
        Object instance = clazz.getDeclaredConstructor().newInstance();
        Method run = clazz.getMethod("run");

        assertSandboxRejected(() -> run.invoke(instance));
    }

    @Test
    void closureDefaultParameterImplicitCastIsChecked() throws Exception {
        Class<?> clazz = compile("""
                class ClosureDefaultParameterCast {
                    void run() {
                        def closure = { java.io.File file = ['/tmp'] -> file }
                        closure()
                    }
                }
                """);
        register();
        Object instance = clazz.getDeclaredConstructor().newInstance();

        assertSandboxRejected(() -> clazz.getMethod("run").invoke(instance));
    }

    @Test
    void whitelistedImplicitCastIsAllowed() throws Exception {
        Class<?> clazz = compile("""
                class AllowedImplicitCast {
                    java.io.File file = ['/tmp']
                }
                """);
        register("new java.io.File java.lang.String");

        assertDoesNotThrow(() -> clazz.getDeclaredConstructor().newInstance());
    }

    @Test
    void explicitConstructorCallIsStillChecked() throws Exception {
        Class<?> clazz = compile("""
                class ExplicitConstructor {
                    java.io.File file = new java.io.File('/tmp')
                }
                """);
        register();

        assertSandboxRejected(() -> clazz.getDeclaredConstructor().newInstance());
    }
}
