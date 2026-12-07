require 'sinatra'
require 'json'

post '/calc' do
  expr = params[:expr]
  result = eval(expr)
  JSON.generate({ result: result })
end
