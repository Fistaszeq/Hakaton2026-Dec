#include <iostream>

int myFunction()
{
    std::cout << "This is my function!" << std::endl;
    return 45;
}

int main()
{
    int a = 0;

    for(int i = 0; i < 10; i++)
    {
        a += 1;
        if(i % 2 == 0)
        {
            std::cout << "Even number: " << i << std::endl;
        }
        else
        {
            std::cout << "Odd number: " << i << std::endl;
        }
        std::cout << "Iteration: " << i << std::endl;
    }

    a = 0;
    std::cout << "Hello, World!" << std::endl;
    return a;
}