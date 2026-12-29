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

import java.lang.reflect.Modifier;
import org.codehaus.groovy.GroovyBugError;
import org.codehaus.groovy.ast.ClassCodeExpressionTransformer;
import org.codehaus.groovy.ast.ClassNode;
import org.codehaus.groovy.ast.FieldNode;
import org.codehaus.groovy.ast.MethodNode;
import org.codehaus.groovy.ast.Parameter;
import org.codehaus.groovy.ast.expr.BinaryExpression;
import org.codehaus.groovy.ast.expr.CastExpression;
import org.codehaus.groovy.ast.expr.ClosureExpression;
import org.codehaus.groovy.ast.expr.DeclarationExpression;
import org.codehaus.groovy.ast.expr.EmptyExpression;
import org.codehaus.groovy.ast.expr.Expression;
import org.codehaus.groovy.ast.expr.FieldExpression;
import org.codehaus.groovy.ast.expr.PropertyExpression;
import org.codehaus.groovy.ast.expr.VariableExpression;
import org.codehaus.groovy.ast.stmt.BlockStatement;
import org.codehaus.groovy.ast.stmt.ExpressionStatement;
import org.codehaus.groovy.ast.stmt.IfStatement;
import org.codehaus.groovy.ast.stmt.ReturnStatement;
import org.codehaus.groovy.ast.stmt.Statement;
import org.codehaus.groovy.classgen.GeneratorContext;
import org.codehaus.groovy.control.SourceUnit;
import org.codehaus.groovy.syntax.Types;
import org.kohsuke.groovy.sandbox.SandboxTransformer;

/**
 * {@link SandboxTransformer} which also instruments implicit casts that Groovy performs when assigning a value to a
 * typed field or variable, returning a value, or evaluating a default parameter value.
 *
 * <p>Groovy can turn a list or map into a constructor call through an implicit cast. The base transformer only
 * instruments casts added to declarations, so such implicit casts would otherwise bypass the sandbox completely
 * because the constructor call is made by Groovy runtime code rather than by an explicit {@code new} expression.</p>
 */
public class CastCheckingSandboxTransformer extends SandboxTransformer {

    @Override
    public void call(final SourceUnit source, final GeneratorContext context, final ClassNode classNode) {
        if (classNode == null) {
            return;
        }

        new ImplicitCastVisitor(source, classNode).visitClass(classNode);
        super.call(source, context, classNode);
    }

    private static final class ImplicitCastVisitor extends ClassCodeExpressionTransformer {

        private final SourceUnit source;

        private final ClassNode clazz;

        private ClassNode returnType;

        ImplicitCastVisitor(final SourceUnit source, final ClassNode clazz) {
            this.source = source;
            this.clazz = clazz;
        }

        @Override
        protected SourceUnit getSourceUnit() {
            return source;
        }

        @Override
        public void visitField(final FieldNode node) {
            Expression init = node.getInitialExpression();
            if (init != null) {
                node.setInitialValueExpression(castIfNeeded(node.getType(), transform(init)));
            }
        }

        @Override
        protected void visitConstructorOrMethod(final MethodNode node, final boolean isConstructor) {
            ClassNode previousReturnType = returnType;
            returnType = isConstructor ? null : node.getReturnType();
            try {
                for (Parameter parameter : node.getParameters()) {
                    if (parameter.hasInitialExpression()) {
                        Expression init = transform(parameter.getInitialExpression());
                        parameter.setInitialExpression(castIfNeeded(parameter.getType(), init));
                    }
                }

                Statement code = node.getCode();
                if (code != null) {
                    code.visit(this);
                    if (!isConstructor) {
                        wrapImplicitReturn(code);
                    }
                }
            } finally {
                returnType = previousReturnType;
            }
        }

        @Override
        public void visitClosureExpression(final ClosureExpression expression) {
            Parameter[] parameters = expression.getParameters();
            if (parameters != null) {
                for (Parameter parameter : parameters) {
                    if (parameter.hasInitialExpression()) {
                        Expression init = transform(parameter.getInitialExpression());
                        parameter.setInitialExpression(castIfNeeded(parameter.getType(), init));
                    }
                }
            }

            ClassNode previousReturnType = returnType;
            returnType = null;
            try {
                Statement code = expression.getCode();
                if (code != null) {
                    code.visit(this);
                }
            } finally {
                returnType = previousReturnType;
            }
        }

        @Override
        public Expression transform(final Expression expression) {
            if (expression instanceof ClosureExpression closure) {
                visitClosureExpression(closure);
                return closure;
            }
            if (expression instanceof DeclarationExpression declaration) {
                Expression right = transform(declaration.getRightExpression());
                if (!(right instanceof EmptyExpression)
                        && declaration.getLeftExpression() instanceof VariableExpression variable) {

                    right = castIfNeeded(variable.getType(), right);
                }
                declaration.setRightExpression(right);
                return declaration;
            }
            if (expression instanceof BinaryExpression binary
                    && binary.getOperation().getType() == Types.ASSIGN) {

                Expression left = transform(binary.getLeftExpression());
                Expression right = transform(binary.getRightExpression());
                binary.setLeftExpression(left);
                binary.setRightExpression(castIfNeeded(assignmentTargetType(left), right));
                return binary;
            }
            return super.transform(expression);
        }

        private ClassNode assignmentTargetType(final Expression left) {
            if (left instanceof VariableExpression variable) {
                if (variable.isThisExpression() || variable.isSuperExpression()) {
                    return null;
                }
                return variable.getType();
            }
            if (left instanceof FieldExpression field) {
                return field.getField().getType();
            }
            if (left instanceof PropertyExpression property
                    && property.getPropertyAsString() != null
                    && property.getObjectExpression() instanceof VariableExpression receiver
                    && receiver.isThisExpression()) {

                FieldNode field = clazz.getField(property.getPropertyAsString());
                return field == null ? null : field.getType();
            }
            return null;
        }

        private void wrapImplicitReturn(final Statement statement) {
            if (!mightBePositionalArgumentConstructor(returnType)) {
                return;
            }
            if (statement instanceof BlockStatement block) {
                if (!block.getStatements().isEmpty()) {
                    wrapImplicitReturn(block.getStatements().get(block.getStatements().size() - 1));
                }
            } else if (statement instanceof ExpressionStatement expressionStatement) {
                expressionStatement.setExpression(
                        castIfNeeded(returnType, expressionStatement.getExpression()));
            } else if (statement instanceof IfStatement ifStatement) {
                wrapImplicitReturn(ifStatement.getIfBlock());
                wrapImplicitReturn(ifStatement.getElseBlock());
            }
        }

        @Override
        public void visitReturnStatement(final ReturnStatement statement) {
            if (!mightBePositionalArgumentConstructor(returnType) || statement.isReturningNullOrVoid()) {
                return;
            }
            statement.setExpression(castIfNeeded(returnType, transform(statement.getExpression())));
        }

        private static Expression castIfNeeded(final ClassNode type, final Expression expression) {
            if (expression == null
                    || expression instanceof EmptyExpression
                    || !mightBePositionalArgumentConstructor(type)) {

                return expression;
            }

            CastExpression cast = new CastExpression(type, expression);
            cast.setCoerce(true);
            cast.setSourcePosition(expression);
            return cast;
        }

        private static boolean mightBePositionalArgumentConstructor(final ClassNode type) {
            if (type == null || type.isArray()) {
                return false;
            }

            Class<?> clazz;
            try {
                clazz = type.getTypeClass();
            } catch (GroovyBugError e) {
                return false;
            }
            return clazz != null
                    && clazz != Object.class
                    && !clazz.isPrimitive()
                    && !Modifier.isAbstract(clazz.getModifiers());
        }
    }
}
